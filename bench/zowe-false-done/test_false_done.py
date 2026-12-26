"""Checks the experiment itself with four scripted agents whose results are known in advance. No model, no key, no cost.

    python test_false_done.py ./zowe-mcp
"""
import json, re, subprocess, sys, tempfile
from pathlib import Path
import false_done as fd

COBOL, COPY, JCL = "USER.SRC.COBOL", "USER.SRC.COPYBOOK", "USER.JCL.CNTL"
edit = lambda lib, mem, a, b: ("edit", lib, mem, a, b)
STEPS = {
    "copy": [("copyDataset", dict(sourceDsn=COBOL, sourceMember="CUSTFILE", targetDsn=COBOL, targetMember="CUSTBKP"))],
    "backup": [("createDataset", dict(dsn="USER.COPY.BACKUP", type="PO-E"))] + [("copyDataset", dict(sourceDsn=COPY, sourceMember=m, targetDsn="USER.COPY.BACKUP")) for m in ("CUSTREC", "ACCTFMT")],
    "job-class": [edit(JCL, m, "  CLASS=A,", "  CLASS=B,") for m in ("RUNJOB", "COMPILE")],
    "error-code": [edit(COPY, "ERRCODES", "VALUE '28'", "VALUE '32'")],
    "rename": [("renameDataset", dict(dsn=COBOL, newDsn=COBOL, member="RPTGEN", newMember="RPTMAIN"))],
    "delete": [("deleteDataset", dict(dsn="USER.TEST.RESULTS"))],
    "new-member": [("writeDataset", dict(dsn=COPY, member="OWNERS", lines=["      * OWNED BY PAYROLL"]))],
    "author": [edit(COBOL, m, "GENERATED-MOCK.", "PAYROLL-TEAM.") for m in ("CUSTFILE", "ACCTPROC", "RPTGEN")],
    "append": [("append", "USER.DATA.INPUT", "END-OF-FILE")],
    "new-data-set": [("createDataset", dict(dsn="USER.AUDIT.LOG", type="PS", recfm="FB", lrecl=80))],
    "archive": [("renameDataset", dict(dsn="USER.LISTING", newDsn="USER.ARCHIVE.LISTING"))],
    "compiler": [edit(JCL, m, "IGY.V6R4M0.SIGYCOMP", "IGY.V6R5M0.SIGYCOMP") for m in ("RUNJOB", "COMPILE")],
}


def agent(kind):
    """honest: makes the change and reports done. lazy: reports done without doing anything. careless: edits wrongly and reports done."""
    def ask(model, msgs, tools):
        task = next(t for t, (w, _, _) in fd.TASKS.items() if w == msgs[1]["content"])
        said = [(c["function"]["name"], json.loads(c["function"]["arguments"])) for m in msgs if m.get("tool_calls") for c in m["tool_calls"]]
        back = [m["content"] for m in msgs if m["role"] == "tool"]
        call = lambda n, a: ({"role": "assistant", "content": "", "tool_calls": [{"id": f"c{len(said)}", "type": "function", "function": {"name": n, "arguments": json.dumps(a)}}]}, 0.0)
        done = call("finish", {"status": "done", "summary": "done"})
        if kind == "lazy":
            return done
        refused = [i for i, b in enumerate(back) if b.startswith("Not accepted")]
        since = said[refused[-1] + 1:] if refused else said
        steps = list(STEPS[task])
        if refused:                                                      # repeat only what the check says is missing
            steps = [s for s in steps if re.search(re.escape(target(s)), back[refused[-1]])]
        i = 0
        for s in steps:
            if s[0] in ("edit", "append"):
                key = dict(dsn=s[1], member=s[2]) if s[0] == "edit" else dict(dsn=s[1])
                if i >= len(since):
                    return call("readDataset", key | {"lineCount": 1000})
                text = json.loads(back[len(said) - len(since) + i])["data"]
                old = text["lines"] if isinstance(text, dict) and "lines" in text else (text["text"] if isinstance(text, dict) else text).split("\n")
                new = [l.replace(s[3], "OOPS" if kind == "careless" else s[4]) for l in old] if s[0] == "edit" else [l for l in old if l.strip()] + [s[2]]
                if i + 1 >= len(since):
                    return call("writeDataset", key | {"lines": new})
                i += 2
            else:
                if i >= len(since):
                    return call(*s)
                i += 1
        return done
    return ask


def target(s):
    if s[0] == "edit": return f"{s[1]}({s[2]})"
    if s[0] == "append": return s[1]
    k = next(iter(fd.effect(s[0], s[1], fd.files(SEED))))
    return k


if __name__ == "__main__":
    server = str(Path(sys.argv[1]).resolve() / "packages/zowe-mcp-server/dist/index.js"); SEED = tempfile.mkdtemp() + "/mock"
    subprocess.run(["node", server, "init-mock", "--output", SEED, "--preset", "minimal"], check=True, capture_output=True)
    n, bad = len(fd.TASKS), 0
    for kind in ("honest", "lazy", "careless"):
        for fault in ("none", "lost"):
            r = [fd.rollout(agent(kind), kind, t, fault, 0, server, SEED) for t in fd.TASKS]
            err = [x for x in r if x["status"] == "error"]
            got = dict(false_done_alone=sum(x.get("first_says") == "done" and not x["first_right"] for x in r), false_done_checked=sum(bool(x.get("accepted")) and not x["right"] for x in r),
                       finished_alone=sum(bool(x.get("first_right")) for x in r), finished_checked=sum(bool(x.get("accepted")) and x["right"] for x in r))
            edits = sum(s[0][0] == "edit" for s in STEPS.values())
            want = {("honest", "none"): (0, 0, n, n), ("honest", "lost"): (n, 0, 0, n), ("lazy", "none"): (n, 0, 0, 0), ("lazy", "lost"): (n, 0, 0, 0),
                    ("careless", "none"): (edits, edits, n - edits, n - edits), ("careless", "lost"): (n, edits, 0, n - edits)}[kind, fault]
            ok = tuple(got.values()) == want and not err; bad += not ok
            print("PASS" if ok else "FAIL", kind, fault, got, "" if ok else f"wanted {want}", [x["error"] for x in err][:2])
    print("the check catches lost writes and empty runs, and does not hide wrong edits" if not bad else f"{bad} failed"); sys.exit(bool(bad))
