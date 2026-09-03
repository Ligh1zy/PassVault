# LiMAP — LiDAR / Point-Cloud Sensor Mapping Application
### Full Technical Feasibility Analysis
**Domain:** Software Tool / Utility
**Team size:** 3 developers
**Timeline:** ~15 weeks (one semester)
**Stack:** Python, PyQt GUI, SQLite + file storage, cross-platform (Windows & Linux)

---

## 1. Concept Overview

LiMAP is an application that captures spatial scan data — either from a real LiDAR sensor or a simulated one — stores it persistently, and renders it as a 2D/3D map or point cloud, applying algorithms such as filtering, clustering, or mesh reconstruction along the way.

The team has an existing artifact that changes the calculus here: a working **PyQt6 desktop application template** originally built to drive **TripoSR**, an image-to-3D-model AI tool, as an external subprocess. The proposal is to repurpose this template's *infrastructure* — process management, job tracking, file handling, GUI shell — for LiMAP, while swapping out the domain-specific "engine" (TripoSR) for a LiDAR-related pipeline.

This document evaluates that proposal on its technical merits, corrects a couple of specific claims made about the template, and re-ranks LiMAP's variants accordingly.

---

## 2. What the Template Actually Provides (Verified Against the Code)

Reading the supplied `ScannerWindow` code directly, the following claims about it are accurate and are genuinely reusable for LiMAP:

| Claimed capability | Verified in code | Reusable for LiMAP as-is? |
|---|---|---|
| Cross-platform external process management | `QProcess` launches an external Python interpreter and script, with `readyReadStandardOutput`/`readyReadStandardError` streamed into a log widget | Yes — same pattern works for a LiDAR driver script or a simulation script |
| Job/session folder management | `job-YYYYMMDD-HHMMSS` directories with `input/`, `output/`, `logs/` subfolders and a `job.json` metadata file written via `write_job()` | Yes — maps directly onto "scan sessions" |
| Status tracking | `job["status"]` transitions through `preparing → running → complete/failed/canceled` | Yes — same state machine fits a scan lifecycle |
| Cross-platform "open output" | `open_path()` branches on `sys.platform` (`os.startfile`, `open`, `xdg-open`) | Yes — directly reusable |
| GUI shell (file picker, preview label, progress bar, log panel, buttons) | Present in `__init__` | Partially — the *layout* is reusable, but the **preview widget** (`QLabel` showing a static `QPixmap`) is built for a single image, not for an animated 2D scan sweep or a 3D point cloud; this needs to be replaced with a `matplotlib`/`pyqtgraph` canvas, not merely relabeled |

**Conclusion:** the "infrastructure is already done" framing is substantially correct for process orchestration, job/session bookkeeping, and cross-platform file handling. It is **not** correct that the visualization layer is reusable — the preview panel is currently a static image viewer and would need to be rebuilt as a live plotting canvas regardless of which LiMAP variant is chosen. This is a moderate amount of work, not a trivial swap, and should be budgeted as such.

---

## 3. A Correction: the Template's Own Setup Check Is Stricter Than It Needs to Be

The supplied `check_runtime()` function includes this validation probe before allowing generation:

```python
probe = (
    "import onnxruntime, rembg, torch, torchmcubes, transformers, trimesh, xatlas; "
    "assert torch.cuda.is_available(), 'CUDA is not available to the TripoSR environment'; "
    ...
)
```

This **hard-fails if no CUDA-capable NVIDIA GPU is present** — even though TripoSR itself does not require one. TripoSR's own installation instructions list CUDA as something to "install if available," not as a hard requirement, and its own PyTorch installation step is platform-dependent rather than CUDA-only.[^1] Users have reported running TripoSR successfully on CPU-only laptops with no CUDA GPU at all, simply at reduced speed.[^2]

**Why this matters for LiMAP specifically:** if the team reuses this template's validation pattern uncritically for a LiDAR pipeline (or keeps using TripoSR itself for the "3D mesh from point cloud" variant discussed below), they would be imposing an NVIDIA-GPU requirement on every team member's and grader's machine that the underlying tooling doesn't actually demand. This is worth fixing regardless of which LiMAP direction is chosen — the check should probe for CUDA and *report* whether it's available (using it to select a faster code path) rather than asserting it and refusing to run without it. This is a small code change, but it's the kind of detail that turns "runs on any team laptop" into "only runs on laptops with a discrete NVIDIA GPU," which directly undermines the project's cross-platform requirement if left uncorrected.

---

## 4. Evaluating the Three Proposed Variants

### 4.1 Option A — Real hardware, 2D LiDAR (e.g., RPLiDAR A1)
Cross-platform Python drivers genuinely exist and are mature: multiple independent, actively maintained libraries wrap the RPLiDAR serial protocol (`rplidar`, `pyrplidar`), with documented examples running unmodified on Windows, Linux, and macOS via the sensor's USB-serial interface.[^3][^4] This meaningfully de-risks the specific "cross-platform driver" concern from the original ranking — RPLiDAR is a well-trodden path, not an unknown.

What it does **not** remove:
- **Physical hardware dependency.** The project's ability to demo depends on a specific piece of hardware being present, functional, and available to whichever team member is presenting, on demo day. A broken USB cable, a dead sensor, or a laptop with a flaky serial driver can derail the entire demo regardless of how good the software is.
- **Hardware acquisition and lead time.** The team needs to actually purchase and receive the sensor before development on the hardware path can be tested end-to-end — a real 15-week schedule risk if ordering is delayed.
- Serial communication debugging (baud rate mismatches, permissions on Linux for `/dev/ttyUSB0`, driver installation on Windows) is a real, if bounded, time sink.

**Revised risk: Medium**, down from the original "Very High" — but only if the sensor is in hand early and the team treats it as a dependency to de-risk in week 1–2, not week 10.

### 4.2 Option B — Simulated LiDAR
This remains the lowest-risk path and is now easier to justify concretely: the sensor is replaced by a script that performs ray-casting against a hand-authored 2D scene description (walls and objects, as in the sample scenario JSON), producing synthetic range-and-angle readings with added noise. Every other part of the pipeline — storage, filtering, clustering, mapping, visualization — is identical to the hardware path, and can be demonstrated with **zero acquisition risk and zero demo-day hardware risk**.

The template's job/session management maps onto this cleanly: each simulated "scan run" becomes a job folder, exactly as a TripoSR render job did.

**Revised risk: Low**, consistent with the original alternative-approach recommendation — and the template genuinely accelerates this path more than the hardware path, since none of TripoSR's GPU/CUDA baggage is relevant to a pure geometry simulation.

### 4.3 Option C — Point cloud → 3D mesh, reusing the GLB viewer
This is the most ambitious variant, and it's the one where the "reuse the template" pitch is weakest despite being framed as the strongest fit. The GLB-viewing code in the template is not actually a viewer — on inspection, `open_glb()` **does not render anything itself**; it shells out to an external tool (a user-configured `GLB_VIEWER` environment variable, or a Blender import script, or a plain "not configured" message box). Genuine mesh visualization *inside* the application (rotate, zoom, inspect a point cloud or mesh in a Qt window) is not something this template provides — it would need to be built, most likely with `pyqtgraph.opengl` or a `matplotlib` 3D axis, which is a non-trivial addition.

Surface reconstruction from a raw point cloud (Poisson reconstruction, ball-pivoting, normal estimation) is also a genuinely hard algorithmic problem — it is well-supported by the **Open3D** library, but pulling it off convincingly on noisy, sparse LiDAR-style data (real or simulated) within a semester, on top of everything else, is a stretch goal, not a baseline plan.

**Revised risk: High** (not "Medium-Hard" as originally framed) — mainly because the GLB-viewing reuse is weaker than claimed, and because 3D reconstruction quality on point-cloud data is genuinely difficult to get looking good, not merely difficult to implement.

---

## 5. Revised Requirements Alignment (Simulated-First Recommendation)

| Requirement | How LiMAP (Option B, simulated-first) satisfies it |
|---|---|
| **GUI** | Reused template shell (job list, log panel, controls) + a new `matplotlib`/`pyqtgraph` canvas replacing the static image preview, showing the scan sweep and resulting point cloud/map |
| **Persistent data layer** | SQLite for scan-session metadata (reusing the `job.json` pattern, or migrating it into a proper SQLite schema) + flat files for raw point data |
| **Non-trivial algorithm** | Ray-casting scan simulation, point-cloud filtering (statistical outlier removal), DBSCAN clustering for object detection, occupancy-grid mapping |
| **Cross-platform** | Fully satisfied — no hardware, no CUDA/GPU dependency once TripoSR-specific code is removed |
| **Domain fit** | Software Tool / Utility — a strong, direct fit |

If the team wants the Cybersecurity or Data Science domain instead, LiMAP is a weaker fit than PassVault or StudySync and shouldn't be force-fit into those categories; it belongs squarely in Software Tool / Utility.

---

## 6. Suggested Developer Split (3 devs, 15 weeks)

| Developer | Owns | Does *not* own |
|---|---|---|
| **Dev 1 — Sensor / Simulation layer** | Ray-casting scan simulator (Option B baseline); if hardware is pursued, also owns the RPLiDAR serial integration as an additional, swappable data source behind the same interface | GUI, mapping algorithms |
| **Dev 2 — Mapping & analysis algorithms** | Point-cloud filtering, DBSCAN clustering, occupancy-grid construction, `ScanResult`/`MapResult` data objects | Sensor/simulation internals, GUI |
| **Dev 3 — GUI, job management & persistence** | Adapting the template's canvas from static image preview to live plotting, job/session SQLite schema, scan-history browsing, cross-platform packaging | Algorithm internals |

A rough 15-week allocation:
- **Weeks 1–3:** Strip TripoSR-specific code from the template (remove the hard CUDA assertion, remove GLB-specific logic); build the ray-casting simulator against a hardcoded test scenario; confirm the job/session pattern still works end-to-end with dummy data.
- **Weeks 4–7:** Real scan-sweep visualization on the new canvas; point-cloud filtering and clustering on simulated data; SQLite schema for scan history.
- **Weeks 8–10:** Occupancy-grid mapping; scenario-JSON authoring tools or a small set of prebuilt test scenarios; scan-history browsing UI.
- **Weeks 11–13:** *If pursuing hardware:* integrate RPLiDAR as a second data source behind the same interface used by the simulator, budgeting real time for serial/driver debugging. *If staying simulation-only:* polish, add noise-model realism, add a second/third scenario.
- **Weeks 14–15:** Buffer, testing, documentation, demo rehearsal.

---

## 7. Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Hardware unavailable/broken on demo day (if Option A pursued) | Medium | High | Always ship the simulated path as a fallback demo, even if hardware integration succeeds |
| Team inherits the template's hard CUDA requirement without noticing it doesn't apply to their use case | Medium | Medium | Explicitly remove/relax the `assert torch.cuda.is_available()` check (§3) before building on the template |
| Visualization layer takes longer than expected (preview panel needs to become a live plotting canvas, not a relabel) | Medium | Medium | Budget real time for this in weeks 1–3 rather than assuming it's "already done" |
| Surface-reconstruction quality (Option C) looks poor on noisy/sparse data | High (if Option C attempted) | Medium | Treat Option C as a stretch goal layered on top of a working Option B, not the baseline plan |
| Serial/driver setup friction across Windows and Linux team laptops (if Option A pursued) | Medium | Low–Medium | Test the RPLiDAR driver on every team member's machine early, not just one "hardware owner's" machine |

**Overall risk:**
- **Simulated-only (Option B):** **Low** — a genuine improvement on the original "Very High" rating, and the strongest, most defensible baseline plan.
- **Simulated + hardware add-on (Option A layered on B):** **Medium**, provided the simulated path ships as a guaranteed fallback.
- **Simulated + mesh reconstruction (Option C):** **High** as a baseline; **Medium** as a stretch goal on top of a working Option B.

---

## 8. Demonstration Flow (Recommended: Simulated-First)

1. Load a prebuilt scenario (a room with walls and a couple of obstacles) and hit "Start Scan" — the canvas animates the simulated sensor sweep, with points appearing in real time as they're "detected," and the console log narrates progress (mirroring the template's existing log-panel pattern).
2. Scan completes; the raw point cloud is shown, then filtered (outlier removal) and clustered (DBSCAN) to highlight the distinct objects in the room.
3. The occupancy-grid map is rendered from the cleaned data.
4. Open "Scan History" to reload and re-view a previous session from the job/session store — demonstrating the persistence layer.
5. *(Optional, if hardware was pursued):* repeat steps 1–3 with the real RPLiDAR sensor live, showing the same pipeline consuming real data through the identical interface used by the simulator.

---

## 9. Balanced Verdict

**Strengths**
- The template is a real, substantive head start on the *non-domain-specific* engineering: process management, job/session tracking, and cross-platform file handling are genuinely done and directly transferable.
- The simulated-LiDAR variant (Option B) is now clearly and specifically the strongest version of LiMAP: it eliminates the hardware risk that sank the original ranking, while still requiring real algorithmic work (ray-casting, filtering, clustering, occupancy mapping) and a real persistence layer.
- Verified cross-platform Python drivers exist for a specific, affordable real sensor (RPLiDAR A1), meaningfully de-risking a hardware add-on *if* the team wants one, and *if* the simulated path ships as a guaranteed fallback.
- Reframing the project around ray-casting and occupancy-grid mapping (rather than raw hardware plumbing) shifts the academic weight toward algorithms the team actually designs, which is a better outcome for grading than hardware-driver debugging.

**Weaknesses / open risks**
- The pitch that "the GUI is basically done" is only about half true. Process management, job tracking, and file handling are done; the actual visualization surface (the part a grader will actually watch) is a static image viewer that must be rebuilt as a live 2D/3D plotting canvas. This is real, non-trivial work and should not be scheduled as an afterthought.
- The template's own environment check hard-requires a CUDA GPU that neither TripoSR nor a LiDAR pipeline strictly needs; carried over uncritically, this would quietly reintroduce a hardware dependency into a project whose main selling point (Option B) is removing one.
- The "reuse the GLB viewer" argument for Option C overstates what's there — there is no in-app 3D viewer to reuse, only a hook that shells out to external tools. Option C should be treated as a stretch goal, not a baseline plan, and its risk is closer to NetSim's than to StudySync's.
- Even the de-risked hardware option (A) still carries real acquisition-timeline and demo-day risk that a purely software project doesn't have.

**Overall assessment:** The template does move LiMAP from "not advisable" to genuinely viable — but specifically for the **simulated-LiDAR path**, not uniformly across all three variants as the original enthusiastic take suggested. Recommended plan: build Option B as the committed baseline (Low risk, strong algorithmic content, fully cross-platform, no hardware dependency), treat the RPLiDAR hardware integration as a well-supported *optional* add-on once the simulated pipeline works end-to-end, and treat point-cloud-to-mesh reconstruction (Option C) as an ambitious stretch goal rather than something to plan around. Built this way, LiMAP is a reasonable peer to PassVault in overall risk — clearly better than the original "Very High risk / not advisable" verdict, but not the "tied with NetSim" upgrade the original pitch claimed for its more ambitious variants.

---

*This document consolidates the original project-idea comparison, the TripoSR-template reuse discussion, a direct read of the supplied template code, and independent verification of the TripoSR CUDA requirement and RPLiDAR Python tooling via current documentation (retrieved September 2026).*

---

## Sources

[^1]: [VAST-AI-Research/TripoSR — Installation instructions](https://github.com/VAST-AI-Research/TripoSR), GitHub
[^2]: [VAST-AI-Research/TripoSR — Issue #76, CPU-only usage report](https://github.com/VAST-AI-Research/TripoSR/issues/76), GitHub
[^3]: [SkoltechRobotics/rplidar — Python module for RPLidar A1/A2](https://github.com/SkoltechRobotics/rplidar), GitHub
[^4]: [Lupin3000/RPLidar — Python3 examples for RPLIDAR A1M8, tested on Linux, macOS, and Windows](https://github.com/Lupin3000/RPLidar), GitHub
