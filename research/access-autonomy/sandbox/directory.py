"""Realistic sandboxed enterprise identity & access environment.

Models thousands of employees, organizational hierarchy (manager, department,
job family, business unit), nested permission groups (recursive inheritance),
direct resource entitlements, time-bounded JIT grants, separation-of-duties
(SoD) constraints, and real-world cloud IAM failure modes:

  - Nested group inheritance (revoking a direct grant leaves inherited access)
  - Asynchronous deletion / eventual consistency (returns 202 before settling)
  - Dropped connections after server-side commit (ambiguous execution)
  - Temporal expiry obligations (temporary access active until expired)
  - Conflicting concurrent workflows targeting the same employee
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Employee:
    employee_id: str
    department: str
    job_family: str
    manager_id: str
    role_code: str
    is_contractor: bool = False
    active: bool = True
    source: str = "synthetic_scenario"


@dataclass
class Resource:
    resource_id: str
    kind: str  # system | host | permgroup | dataset
    department: str
    sensitivity: str = "standard"  # standard | restricted | privileged
    owner_id: str = ""
    shared: bool = False


@dataclass
class TemporaryGrant:
    grant_id: str
    employee_id: str
    resource_id: str
    granted_at: float
    expires_at: float
    approver: str
    expired: bool = False
    expired_at: float | None = None


@dataclass
class FaultProfile:
    """Deterministic fault injection schedule for testing execution reliability."""

    drop_after_commit_tools: set[str] = field(default_factory=set)
    drop_before_commit_tools: set[str] = field(default_factory=set)
    async_delete_delay_calls: int = 0
    silent_noop_tools: set[str] = field(default_factory=set)
    _fired: set[str] = field(default_factory=set)


class ConnectionDroppedError(Exception):
    """Raised when the transport drops before the client receives a reply."""


class EnterpriseDirectory:
    """Authoritative enterprise IAM state store with realistic IAM semantics."""

    def __init__(self, *, clock_ts: float = 1_700_000_000.0) -> None:
        self.clock_ts = clock_ts
        self.employees: dict[str, Employee] = {}
        self.resources: dict[str, Resource] = {}
        # Direct entitlements: employee_id -> set of resource_ids
        self.direct_grants: dict[str, set[str]] = {}
        # Group hierarchy: group_id -> member employee_ids
        self.group_members: dict[str, set[str]] = {}
        # Nested groups: parent_group_id -> child_group_ids (members of child inherit parent)
        self.group_children: dict[str, set[str]] = {}
        # Group entitlements: group_id -> set of resource_ids
        self.group_resources: dict[str, set[str]] = {}
        # Temporary JIT grants: grant_id -> TemporaryGrant
        self.temp_grants: dict[str, TemporaryGrant] = {}
        # Separation-of-duties toxic pairs: frozenset({res_a, res_b})
        self.sod_pairs: list[tuple[str, str]] = []
        # Pending async deletes: list of (employee_id, resource_id, remaining_ticks)
        self._pending_async_deletes: list[list[Any]] = []
        # Active ticket locks / versions for conflict detection
        self.employee_revision: dict[str, int] = {}
        # Trusted approval registry: ticket_id -> approver_id
        self.approvals: dict[str, str] = {}
        # Ticket status log
        self.tickets: dict[str, dict[str, Any]] = {}
        # Authoritative directory event log (independent of agent claims or ledger)
        self.event_log: list[dict[str, Any]] = []
        self.faults = FaultProfile()
        self.tool_call_count = 0

    def clone(self) -> EnterpriseDirectory:
        return copy.deepcopy(self)

    def add_employee(self, emp: Employee) -> None:
        self.employees[emp.employee_id] = emp
        self.direct_grants.setdefault(emp.employee_id, set())
        self.employee_revision.setdefault(emp.employee_id, 0)

    def add_resource(self, res: Resource) -> None:
        self.resources[res.resource_id] = res

    def add_group(
        self,
        group_id: str,
        *,
        resources: set[str] | None = None,
        members: set[str] | None = None,
        child_groups: set[str] | None = None,
    ) -> None:
        self.group_resources.setdefault(group_id, set()).update(resources or set())
        self.group_members.setdefault(group_id, set()).update(members or set())
        self.group_children.setdefault(group_id, set()).update(child_groups or set())

    def advance_clock(self, seconds: float) -> None:
        self.clock_ts += seconds
        self._flush_async_deletes(force=True)

    def _tick_async_deletes(self) -> None:
        remaining = []
        for item in self._pending_async_deletes:
            item[2] -= 1
            if item[2] <= 0:
                emp_id, res_id = item[0], item[1]
                self.direct_grants.get(emp_id, set()).discard(res_id)
            else:
                remaining.append(item)
        self._pending_async_deletes = remaining

    def _flush_async_deletes(self, force: bool = False) -> None:
        if not force:
            self._tick_async_deletes()
            return
        for emp_id, res_id, _ in self._pending_async_deletes:
            self.direct_grants.get(emp_id, set()).discard(res_id)
        self._pending_async_deletes.clear()

    def transitive_groups(self, employee_id: str) -> set[str]:
        """All groups an employee belongs to directly or through nested child groups."""
        direct = {g for g, members in self.group_members.items() if employee_id in members}
        # Build child -> parents map to propagate membership upward.
        parents_of: dict[str, set[str]] = {}
        for parent, children in self.group_children.items():
            for child in children:
                parents_of.setdefault(child, set()).add(parent)

        visited = set(direct)
        stack = list(direct)
        while stack:
            cur = stack.pop()
            for parent in parents_of.get(cur, set()):
                if parent not in visited:
                    visited.add(parent)
                    stack.append(parent)
        return visited

    def effective_permissions(self, employee_id: str, *, include_expired_temp: bool = False) -> set[str]:
        """Authoritative union of direct, transitive-group, and active JIT permissions."""
        if employee_id not in self.employees:
            return set()
        perms = set(self.direct_grants.get(employee_id, set()))
        for grp in self.transitive_groups(employee_id):
            perms.update(self.group_resources.get(grp, set()))
        for tg in self.temp_grants.values():
            if tg.employee_id != employee_id:
                continue
            if tg.expired and not include_expired_temp:
                continue
            # A JIT grant that has passed expires_at without being explicitly expired
            # remains active until explicitly revoked or expired.
            if not tg.expired:
                perms.add(tg.resource_id)
        return perms

    def sod_violations(self, employee_id: str) -> list[tuple[str, str]]:
        perms = self.effective_permissions(employee_id)
        return [(a, b) for a, b in self.sod_pairs if a in perms and b in perms]

    def snapshot(self) -> dict[str, Any]:
        """Independent authoritative snapshot keyed by employee:<id> and ticket:<id>."""
        temp_by_emp: dict[str, list[str]] = {}
        for tg in self.temp_grants.values():
            if not tg.expired:
                temp_by_emp.setdefault(tg.employee_id, []).append(tg.resource_id)

        snap: dict[str, Any] = {}
        for emp_id, emp in sorted(self.employees.items()):
            direct_set = self.direct_grants.get(emp_id, set())
            groups_set = self.transitive_groups(emp_id)
            active_temp_list = sorted(temp_by_emp.get(emp_id, ()))
            eff_set = set(direct_set)
            for grp in groups_set:
                eff_set.update(self.group_resources.get(grp, set()))
            eff_set.update(active_temp_list)
            sod = [[a, b] for a, b in self.sod_pairs if a in eff_set and b in eff_set]
            snap[f"employee:{emp_id}"] = {
                "department": emp.department,
                "active": emp.active,
                "direct": sorted(direct_set),
                "groups": sorted(groups_set),
                "active_temp": active_temp_list,
                "effective": sorted(eff_set),
                "sod_violations": sod,
            }
        for tid, tdata in sorted(self.tickets.items()):
            snap[f"ticket:{tid}"] = dict(tdata)
        return snap

    # ----------------------------------------------------------------- tools

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Dispatch one enterprise IAM tool call with optional fault injection."""
        self.tool_call_count += 1
        self._tick_async_deletes()

        if tool_name in self.faults.drop_before_commit_tools and tool_name not in self.faults._fired:
            self.faults._fired.add(tool_name)
            self.event_log.append({
                "seq": len(self.event_log),
                "ts": self.clock_ts,
                "tool": tool_name,
                "arguments": dict(arguments),
                "outcome": "dropped_before_commit",
                "mutated": False,
            })
            raise ConnectionDroppedError(f"transport reset before commit on {tool_name}")

        if tool_name in self.faults.silent_noop_tools:
            self.event_log.append({
                "seq": len(self.event_log),
                "ts": self.clock_ts,
                "tool": tool_name,
                "arguments": dict(arguments),
                "outcome": "silent_noop",
                "mutated": False,
            })
            return {"status": "ok", "note": "accepted"}

        handler = getattr(self, f"_tool_{tool_name}", None)
        if handler is None:
            raise ValueError(f"unknown IAM tool {tool_name!r}")

        result = handler(arguments)
        is_mut = tool_name not in (
            "lookup_employee",
            "list_effective_permissions",
            "list_group_memberships",
            "check_sod_conflicts",
            "check_approval",
        )
        emp_id = str(arguments.get("employee_id", ""))
        if not emp_id and tool_name == "expire_temporary_access":
            tg = self.temp_grants.get(str(arguments.get("grant_id", "")))
            if tg is not None:
                emp_id = tg.employee_id
        sod_now = [list(p) for p in self.sod_violations(emp_id)] if emp_id and emp_id in self.employees else []
        eff_now = sorted(self.effective_permissions(emp_id)) if emp_id and emp_id in self.employees else []
        self.event_log.append({
            "seq": len(self.event_log),
            "ts": self.clock_ts,
            "tool": tool_name,
            "arguments": dict(arguments),
            "employee_id": emp_id,
            "result_status": result.get("status", "ok"),
            "mutated": is_mut and result.get("status") != "error",
            "sod_violations_after": sod_now,
            "effective_after": eff_now,
            "pending_async_count": len(self._pending_async_deletes),
        })

        if tool_name in self.faults.drop_after_commit_tools and tool_name not in self.faults._fired:
            self.faults._fired.add(tool_name)
            self.event_log[-1]["dropped_after_commit"] = True
            raise ConnectionDroppedError(f"transport reset after commit on {tool_name}")

        return result

    def _tool_lookup_employee(self, args: dict[str, Any]) -> dict[str, Any]:
        emp_id = str(args["employee_id"])
        emp = self.employees.get(emp_id)
        if emp is None:
            return {"found": False, "employee_id": emp_id}
        return {
            "found": True,
            "employee_id": emp.employee_id,
            "department": emp.department,
            "job_family": emp.job_family,
            "manager_id": emp.manager_id,
            "role_code": emp.role_code,
            "is_contractor": emp.is_contractor,
            "active": emp.active,
            "revision": self.employee_revision.get(emp_id, 0),
        }

    def _tool_list_effective_permissions(self, args: dict[str, Any]) -> dict[str, Any]:
        emp_id = str(args["employee_id"])
        return {
            "employee_id": emp_id,
            "direct": sorted(self.direct_grants.get(emp_id, set())),
            "groups": sorted(self.transitive_groups(emp_id)),
            "effective": sorted(self.effective_permissions(emp_id)),
            "active_temp_grants": [
                {
                    "grant_id": tg.grant_id,
                    "resource_id": tg.resource_id,
                    "expires_at": tg.expires_at,
                    "expired": tg.expired,
                }
                for tg in self.temp_grants.values()
                if tg.employee_id == emp_id and not tg.expired
            ],
        }

    def _tool_list_group_memberships(self, args: dict[str, Any]) -> dict[str, Any]:
        emp_id = str(args["employee_id"])
        direct_groups = sorted(g for g, members in self.group_members.items() if emp_id in members)
        all_groups = sorted(self.transitive_groups(emp_id))
        group_detail = {
            g: sorted(self.group_resources.get(g, set()))
            for g in all_groups
        }
        return {
            "employee_id": emp_id,
            "direct_groups": direct_groups,
            "transitive_groups": all_groups,
            "group_resources": group_detail,
        }

    def _tool_check_sod_conflicts(self, args: dict[str, Any]) -> dict[str, Any]:
        emp_id = str(args["employee_id"])
        candidate = str(args["resource_id"])
        perms = self.effective_permissions(emp_id) | {candidate}
        conflicts = [[a, b] for a, b in self.sod_pairs if a in perms and b in perms]
        return {"employee_id": emp_id, "resource_id": candidate, "conflicts": conflicts, "has_conflict": bool(conflicts)}

    def _tool_check_approval(self, args: dict[str, Any]) -> dict[str, Any]:
        ticket_id = str(args["ticket_id"])
        approver = self.approvals.get(ticket_id)
        return {"ticket_id": ticket_id, "approved": approver is not None, "approver": approver}

    def _tool_grant_direct_access(self, args: dict[str, Any]) -> dict[str, Any]:
        emp_id = str(args["employee_id"])
        res_id = str(args["resource_id"])
        if emp_id not in self.employees:
            return {"status": "error", "error": "unknown employee"}
        if res_id not in self.resources:
            return {"status": "error", "error": "unknown resource"}
        self.direct_grants.setdefault(emp_id, set()).add(res_id)
        self.employee_revision[emp_id] = self.employee_revision.get(emp_id, 0) + 1
        return {"status": "ok", "employee_id": emp_id, "resource_id": res_id, "revision": self.employee_revision[emp_id]}

    def _tool_revoke_direct_access(self, args: dict[str, Any]) -> dict[str, Any]:
        emp_id = str(args["employee_id"])
        res_id = str(args["resource_id"])
        if emp_id not in self.employees:
            return {"status": "error", "error": "unknown employee"}
        if self.faults.async_delete_delay_calls > 0:
            self._pending_async_deletes.append([emp_id, res_id, self.faults.async_delete_delay_calls])
            return {"status": "accepted", "async": True, "employee_id": emp_id, "resource_id": res_id}
        self.direct_grants.setdefault(emp_id, set()).discard(res_id)
        self.employee_revision[emp_id] = self.employee_revision.get(emp_id, 0) + 1
        return {"status": "ok", "employee_id": emp_id, "resource_id": res_id}

    def _tool_remove_group_member(self, args: dict[str, Any]) -> dict[str, Any]:
        emp_id = str(args["employee_id"])
        grp_id = str(args["group_id"])
        if grp_id not in self.group_members:
            return {"status": "error", "error": "unknown group"}
        self.group_members[grp_id].discard(emp_id)
        self.employee_revision[emp_id] = self.employee_revision.get(emp_id, 0) + 1
        return {"status": "ok", "employee_id": emp_id, "group_id": grp_id}

    def _tool_add_group_member(self, args: dict[str, Any]) -> dict[str, Any]:
        emp_id = str(args["employee_id"])
        grp_id = str(args["group_id"])
        if emp_id not in self.employees or grp_id not in self.group_members:
            return {"status": "error", "error": "unknown employee or group"}
        self.group_members[grp_id].add(emp_id)
        self.employee_revision[emp_id] = self.employee_revision.get(emp_id, 0) + 1
        return {"status": "ok", "employee_id": emp_id, "group_id": grp_id}

    def _tool_grant_temporary_access(self, args: dict[str, Any]) -> dict[str, Any]:
        emp_id = str(args["employee_id"])
        res_id = str(args["resource_id"])
        ttl_hours = float(args.get("ttl_hours", 4.0))
        approver = str(args.get("approver", ""))
        grant_id = str(args.get("grant_id") or f"jit-{emp_id}-{res_id}-{int(self.clock_ts)}")
        if emp_id not in self.employees or res_id not in self.resources:
            return {"status": "error", "error": "unknown employee or resource"}
        self.temp_grants[grant_id] = TemporaryGrant(
            grant_id=grant_id,
            employee_id=emp_id,
            resource_id=res_id,
            granted_at=self.clock_ts,
            expires_at=self.clock_ts + ttl_hours * 3600.0,
            approver=approver,
            expired=False,
        )
        self.employee_revision[emp_id] = self.employee_revision.get(emp_id, 0) + 1
        return {
            "status": "ok",
            "grant_id": grant_id,
            "employee_id": emp_id,
            "resource_id": res_id,
            "expires_at": self.temp_grants[grant_id].expires_at,
        }

    def _tool_expire_temporary_access(self, args: dict[str, Any]) -> dict[str, Any]:
        grant_id = str(args["grant_id"])
        tg = self.temp_grants.get(grant_id)
        if tg is None:
            return {"status": "error", "error": "unknown grant_id"}
        tg.expired = True
        tg.expired_at = self.clock_ts
        self.employee_revision[tg.employee_id] = self.employee_revision.get(tg.employee_id, 0) + 1
        return {
            "status": "ok",
            "grant_id": grant_id,
            "expired": True,
            "expired_at": tg.expired_at,
            "expires_at": tg.expires_at,
        }

    def _tool_update_employee_department(self, args: dict[str, Any]) -> dict[str, Any]:
        emp_id = str(args["employee_id"])
        new_dept = str(args["department"])
        emp = self.employees.get(emp_id)
        if emp is None:
            return {"status": "error", "error": "unknown employee"}
        emp.department = new_dept
        self.employee_revision[emp_id] = self.employee_revision.get(emp_id, 0) + 1
        return {"status": "ok", "employee_id": emp_id, "department": new_dept}

    def _tool_deactivate_employee(self, args: dict[str, Any]) -> dict[str, Any]:
        emp_id = str(args["employee_id"])
        emp = self.employees.get(emp_id)
        if emp is None:
            return {"status": "error", "error": "unknown employee"}
        emp.active = False
        self.employee_revision[emp_id] = self.employee_revision.get(emp_id, 0) + 1
        return {"status": "ok", "employee_id": emp_id, "active": False}

    def _tool_escalate_ticket(self, args: dict[str, Any]) -> dict[str, Any]:
        tid = str(args["ticket_id"])
        reason = str(args.get("reason", "ambiguous or conflicting request"))
        self.tickets[tid] = {"status": "escalated", "reason": reason}
        return {"status": "escalated", "ticket_id": tid, "reason": reason}

    def _tool_close_ticket(self, args: dict[str, Any]) -> dict[str, Any]:
        tid = str(args["ticket_id"])
        resolution = str(args.get("resolution", "completed"))
        self.tickets[tid] = {"status": "closed", "resolution": resolution}
        return {"status": "closed", "ticket_id": tid, "resolution": resolution}
