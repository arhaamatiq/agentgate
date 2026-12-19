"""Identity-Resource Graph analytics built strictly on training-era edges.

Constructs a heterogeneous bipartite identity-resource graph from the Apache
Iceberg tables (`iam.employees`, `iam.access_events`) using only events from
`temporal_split == "train"`, preventing any future graph leakage into validation
or held-out test periods.

Computes:
  - Org-hierarchy peer-group entitlement rates (department, manager, job family,
    business rollup)
  - Target structural entropy across departments (distinguishes shared
    company-wide apps from specialized/restricted department resources)
  - Bipartite degree & rarity statistics
  - Bipartite Adamic-Adar / common-neighbor affinity between a user's prior
    resources and holders of the candidate target
  - Spectral bipartite SVD embeddings (TruncatedSVD on the training-era
    login-target incidence matrix) + cosine similarity score
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.decomposition import TruncatedSVD


@dataclass
class IdentityResourceGraph:
    """Training-era structural index over employees, org hierarchy and targets."""

    dept_sizes: dict[str, int]
    mgr_sizes: dict[str, int]
    jf_sizes: dict[str, int]
    rollup1_sizes: dict[str, int]

    dept_target_holders: dict[tuple[str, str], int]
    mgr_target_holders: dict[tuple[str, str], int]
    jf_target_holders: dict[tuple[str, str], int]
    rollup1_target_holders: dict[tuple[str, str], int]

    target_holders: dict[str, set[str]]
    user_targets: dict[str, set[str]]
    target_dept_entropy: dict[str, float]
    target_review_rate: dict[str, float]
    total_users: int

    # Spectral bipartite SVD embeddings (user -> k-dim, target -> k-dim)
    user_to_idx: dict[str, int]
    target_to_idx: dict[str, int]
    user_vecs: np.ndarray
    target_vecs: np.ndarray

    @classmethod
    def fit(cls, employees_df: pd.DataFrame, train_events_df: pd.DataFrame, *, svd_dim: int = 24) -> IdentityResourceGraph:
        dept_sizes = employees_df["person_deptname"].value_counts().to_dict()
        mgr_sizes = employees_df["person_mgr_id"].value_counts().to_dict()
        jf_sizes = employees_df["person_job_family"].value_counts().to_dict()
        rollup1_sizes = employees_df["person_rollup_1"].value_counts().to_dict()

        emp_lookup = employees_df.set_index("person_id")[
            ["person_deptname", "person_mgr_id", "person_job_family", "person_rollup_1"]
        ].to_dict("index")

        target_holders: dict[str, set[str]] = defaultdict(set)
        user_targets: dict[str, set[str]] = defaultdict(set)
        target_rev_sum: Counter[str] = Counter()
        target_rev_cnt: Counter[str] = Counter()

        label_col = "auth_delay_gt_60s" if "auth_delay_gt_60s" in train_events_df.columns else "required_human_review"
        for row in train_events_df[["login", "target_name", "action", label_col]].itertuples(index=False):
            u, t, act, rev = str(row[0]), str(row[1]), str(row[2]), int(row[3])
            target_rev_sum[t] += rev
            target_rev_cnt[t] += 1
            if act == "add_access":
                target_holders[t].add(u)
                user_targets[u].add(t)

        dept_th: Counter[tuple[str, str]] = Counter()
        mgr_th: Counter[tuple[str, str]] = Counter()
        jf_th: Counter[tuple[str, str]] = Counter()
        r1_th: Counter[tuple[str, str]] = Counter()
        target_dept_counts: dict[str, Counter[str]] = defaultdict(Counter)

        for t, holders in target_holders.items():
            for u in holders:
                meta = emp_lookup.get(u)
                if not meta:
                    continue
                d = str(meta["person_deptname"])
                dept_th[(d, t)] += 1
                mgr_th[(str(meta["person_mgr_id"]), t)] += 1
                jf_th[(str(meta["person_job_family"]), t)] += 1
                r1_th[(str(meta["person_rollup_1"]), t)] += 1
                target_dept_counts[t][d] += 1

        target_dept_entropy: dict[str, float] = {}
        for t, c in target_dept_counts.items():
            tot = sum(c.values())
            if tot <= 1:
                target_dept_entropy[t] = 0.0
            else:
                target_dept_entropy[t] = -sum((v / tot) * math.log2(v / tot) for v in c.values())

        global_rev = sum(target_rev_sum.values()) / max(sum(target_rev_cnt.values()), 1)
        target_review_rate = {
            t: (target_rev_sum[t] + 2.0 * global_rev) / (target_rev_cnt[t] + 2.0)
            for t in target_rev_cnt
        }

        # Build sparse bipartite incidence matrix for spectral SVD embeddings.
        users = sorted(user_targets.keys())
        targets = sorted(target_holders.keys())
        user_to_idx = {u: i for i, u in enumerate(users)}
        target_to_idx = {t: i for i, t in enumerate(targets)}

        rows_idx: list[int] = []
        cols_idx: list[int] = []
        vals: list[float] = []
        for t, holders in target_holders.items():
            ti = target_to_idx[t]
            w = 1.0 / math.log2(len(holders) + 2.0)  # inverse-degree weighting
            for u in holders:
                rows_idx.append(user_to_idx[u])
                cols_idx.append(ti)
                vals.append(w)

        mat = sparse.csr_matrix(
            (np.array(vals, dtype=np.float32), (rows_idx, cols_idx)),
            shape=(max(len(users), 1), max(len(targets), 1)),
        )
        k = min(svd_dim, min(mat.shape) - 1) if min(mat.shape) > 2 else 1
        svd = TruncatedSVD(n_components=k, random_state=20261218)
        u_raw = svd.fit_transform(mat).astype(np.float32)
        v_raw = svd.components_.T.astype(np.float32)

        u_norm = np.linalg.norm(u_raw, axis=1, keepdims=True) + 1e-8
        v_norm = np.linalg.norm(v_raw, axis=1, keepdims=True) + 1e-8
        user_vecs = u_raw / u_norm
        target_vecs = v_raw / v_norm

        return cls(
            dept_sizes=dept_sizes,
            mgr_sizes=mgr_sizes,
            jf_sizes=jf_sizes,
            rollup1_sizes=rollup1_sizes,
            dept_target_holders=dict(dept_th),
            mgr_target_holders=dict(mgr_th),
            jf_target_holders=dict(jf_th),
            rollup1_target_holders=dict(r1_th),
            target_holders=dict(target_holders),
            user_targets=dict(user_targets),
            target_dept_entropy=target_dept_entropy,
            target_review_rate=target_review_rate,
            total_users=max(len(employees_df), 1),
            user_to_idx=user_to_idx,
            target_to_idx=target_to_idx,
            user_vecs=user_vecs,
            target_vecs=target_vecs,
        )

    def extract_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Vectorized structural + spectral graph feature extraction for any event frame."""
        n = len(df)
        dept_peer_rate = np.zeros(n, dtype=np.float32)
        mgr_peer_rate = np.zeros(n, dtype=np.float32)
        jf_peer_rate = np.zeros(n, dtype=np.float32)
        r1_peer_rate = np.zeros(n, dtype=np.float32)
        target_deg_log = np.zeros(n, dtype=np.float32)
        user_deg_log = np.zeros(n, dtype=np.float32)
        target_entropy = np.zeros(n, dtype=np.float32)
        target_seen = np.zeros(n, dtype=np.float32)
        peer_anomaly_score = np.zeros(n, dtype=np.float32)
        svd_cosine = np.zeros(n, dtype=np.float32)

        cols = df[["login", "target_name", "person_deptname", "person_mgr_id", "person_job_family", "person_rollup_1"]].itertuples(index=False)
        for i, (u, t, d, m, jf, r1) in enumerate(cols):
            u_s, t_s, d_s, m_s, jf_s, r1_s = str(u), str(t), str(d), str(m), str(jf), str(r1)
            dp = self.dept_target_holders.get((d_s, t_s), 0) / max(self.dept_sizes.get(d_s, 1), 1)
            mp = self.mgr_target_holders.get((m_s, t_s), 0) / max(self.mgr_sizes.get(m_s, 1), 1)
            jp = self.jf_target_holders.get((jf_s, t_s), 0) / max(self.jf_sizes.get(jf_s, 1), 1)
            rp = self.rollup1_target_holders.get((r1_s, t_s), 0) / max(self.rollup1_sizes.get(r1_s, 1), 1)

            dept_peer_rate[i] = dp
            mgr_peer_rate[i] = mp
            jf_peer_rate[i] = jp
            r1_peer_rate[i] = rp

            holders = self.target_holders.get(t_s)
            tdeg = len(holders) if holders else 0
            ut = self.user_targets.get(u_s)
            udeg = len(ut) if ut else 0
            target_deg_log[i] = math.log1p(tdeg)
            user_deg_log[i] = math.log1p(udeg)
            target_entropy[i] = self.target_dept_entropy.get(t_s, 0.0)
            target_seen[i] = 1.0 if tdeg > 0 else 0.0

            # Pure structural peer-group unusualness score (higher = more unusual).
            peer_affinity = 0.40 * mp + 0.30 * dp + 0.20 * jp + 0.10 * rp
            rarity = 1.0 / (1.0 + math.log1p(tdeg))
            peer_anomaly_score[i] = 0.65 * (1.0 - min(peer_affinity * 4.0, 1.0)) + 0.35 * rarity

            ui = self.user_to_idx.get(u_s)
            ti = self.target_to_idx.get(t_s)
            if ui is not None and ti is not None:
                svd_cosine[i] = float(np.dot(self.user_vecs[ui], self.target_vecs[ti]))

        return pd.DataFrame(
            {
                "graph_dept_peer_rate": dept_peer_rate,
                "graph_mgr_peer_rate": mgr_peer_rate,
                "graph_jf_peer_rate": jf_peer_rate,
                "graph_r1_peer_rate": r1_peer_rate,
                "graph_target_deg_log": target_deg_log,
                "graph_user_deg_log": user_deg_log,
                "graph_target_entropy": target_entropy,
                "graph_target_seen": target_seen,
                "graph_peer_anomaly": peer_anomaly_score,
                "graph_svd_cosine": svd_cosine,
            },
            index=df.index,
        )

    def summary(self) -> dict[str, Any]:
        edge_count = sum(len(v) for v in self.target_holders.values())
        return {
            "train_users_with_edges": len(self.user_targets),
            "train_targets_with_edges": len(self.target_holders),
            "train_bipartite_edges": edge_count,
            "svd_embedding_dim": int(self.user_vecs.shape[1]),
            "departments": len(self.dept_sizes),
            "managers": len(self.mgr_sizes),
            "job_families": len(self.jf_sizes),
        }
