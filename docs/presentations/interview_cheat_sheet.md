# Senior AI/Cybersecurity Engineer Interview Cheat Sheet

This document compiles core system design questions, architectural rationales, machine learning decisions, and technical trade-offs to prepare for senior engineering interviews and portfolio presentations.

---

## 🏛️ 1. Architecture & Design Trade-offs

### Q: Why did you build a Hybrid Threat Engine (Rules + ML) instead of a pure Machine Learning model?
> **Answer**: In real-world cybersecurity SOCs, pure machine learning pipelines suffer from two major operational failures:
> 1. **High False-Positive Rates**: ML models often flag normal operational behavior (e.g. standard maintenance scripts executing out of hours) as critical anomalies.
> 2. **Cold Start & Known Signatures**: Known attacks (such as brute force or common scans) are best blocked deterministically using fast, low-overhead rules instead of expensive, probabilistic model inferences.
>
> By engineering a **hybrid scorer**, we combine the deterministic guarantees of industry signature engines (such as Snort or Suricata) with the zero-day adaptive capabilities of statistical unsupervised algorithms (Isolation Forest). This yields a normalized threat score from 0 to 100, where rules establish a robust baseline and ML scores act as high-dimensional amplification signals.

### Q: How did you design the database schemas to support seamless transition to enterprise setups?
> **Answer**: We utilized **SQLAlchemy ORM** to abstract all transactional interactions. Models utilize abstract relational structures (e.g. JSON encoders and standard DateTime attributes). While the demonstration uses SQLite for zero-configuration, instant local execution and memory-isolated testing, the entire schema is 100% PostgreSQL-ready by simply swapping the database connection string, requiring zero modifications to repository queries.

---

## 🧠 2. Machine Learning & Explainable AI (XAI)

### Q: How did you optimize the Tree-Explainer SHAP latency?
> **Answer**: Standard SHAP (SHapley Additive exPlanations) calculations require severe CPU overhead as they compute permutation coalitions across the entire training dataset profile. Generating this synchronously during API requests would choke FastAPI and increase latency to several seconds.
>
> We engineered a two-tier optimization strategy:
> 1. **Representative Background Dataset**: Instead of calculating SHAP values against the entire database, we downsample a representative baseline of 100 background records, preserving mathematical accuracy while reducing execution scope.
> 2. **Thread-Safe In-Memory TTL Cache**: We built an active caching service that stores calculated attributions per-IP for 30 seconds. Consecutive read requests bypass calculations entirely, reducing read latencies to sub-milliseconds.

### Q: Why did you choose Isolation Forest instead of other models (e.g. Autoencoders or One-Class SVM)?
> **Answer**:
> - **One-Class SVM**: Has an $O(n^3)$ training complexity, making it extremely expensive to scale as security logs scale to millions of records.
> - **Autoencoders**: Require deep neural network training, GPUs, and significant background datasets to avoid overfitting.
> - **Isolation Forest**: Performs unsupervised isolation by randomly partitioning feature sets. Because anomalies require fewer splits to isolate, they appear closer to the root of trees. Its training and prediction complexity is exceptionally fast ($O(n \log n)$), runs efficiently on standard CPUs, and isolates zero-day outliers with minimal memory footprints.

---

## 📡 3. Live Stream Systems & Operations

### Q: How does the real-time WebSocket channel scale under production loads?
> **Answer**:
> In our current local compose setup, FastAPI broadcasts telemetry events directly using a thread-safe connection manager. For multi-node scale-out cloud systems, we implement a **Redis Pub/Sub broker**. 
> All backend nodes subscribe to a common Redis channel. When an anomaly is ingested, the node publishes the event to Redis, which automatically multiplexes and broadcasts the payload across all active, horizontally scaled backend nodes to reach connected web console analysts.

### Q: How did you prevent test state leakage during automated integration testing?
> **Answer**:
> We created an isolated testing pipeline inside `backend/tests/test_phase9.py`. The suite creates an **in-memory SQLite database** using SQLAlchemy's `StaticPool`. Every test case starts with a fresh session, seeds its specific mock logs, asserts boundaries, and tears down tables cleanly. This guarantees 100% hermetic isolation, preventing cross-test pollution and database locking issues.
