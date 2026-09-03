# NetSim — Network Topology Designer & Simulator
### Full Technical Feasibility Analysis
**Domain:** Cybersecurity / Networking Education
**Team size:** 3 developers
**Timeline:** ~15 weeks (one semester)
**Stack:** Python, PyQt/tkinter GUI, SQLite/JSON persistence, cross-platform (Windows & Linux)

---

## 1. Concept Overview

NetSim is a desktop application that lets a user build a network topology visually — dragging routers, switches, PCs, servers, and firewalls onto a canvas, wiring them together, assigning IP configuration, and then simulating how a packet would travel across that topology. The goal is educational: help students understand routing, subnetting, and firewall logic by *seeing* the network they configured actually behave (or fail) according to real networking rules.

Two architectural directions were considered for how "simulation" should look and feel:

| Style | Description | Closest real-world analogue |
|---|---|---|
| **A — Real-time animated simulator** | Packets are rendered as moving objects traveling along wires in real time, similar to a live network visualization. | Cisco Packet Tracer |
| **B — Schematic/logic simulator ("Multisim-style")** | The user builds the topology, presses "Simulate," and the backend computes the result instantly; the outcome is shown via a highlighted path and a text log rather than an animation. | Multisim / SPICE-style EDA tools, `ping`/`traceroute` output |

This analysis evaluates Style B as the recommended architecture, since it removes the highest-risk component (real-time animation) while preserving the educational and visual value of the project.

---

## 2. Why the "Schematic Simulator" Reframing Matters

The single biggest technical risk in a from-scratch network simulator is **real-time animation synchronized with a live simulation engine**. That requires a coordinated game loop, careful thread-safety between the simulation and the GUI, and collision/timing logic — none of which is trivial in PyQt, where the GUI event loop is single-threaded and blocking the main thread freezes the interface.

By treating the project as a **discrete-event simulator** instead — where state only changes when the user explicitly triggers a "Simulate" action — the problem becomes much more tractable:

1. The user places components and wires them (a static graph-editing problem).
2. The user sets parameters (IP/subnet, firewall rules) on components (a form-editing problem).
3. The user presses "Simulate."
4. The backend (a pure, GUI-independent Python module) computes the routing decision, applies firewall rules, and returns a structured result: an ordered list of hops, a pass/fail outcome, and a log.
5. The GUI reads that result and updates itself: it highlights the computed path on the canvas and prints the log to a console panel.

This mirrors how real network engineers actually validate a design — with `ping`/`traceroute` and routing-table inspection, not with an animated packet flying across the screen — so the simplification is also more authentic to the domain, not just easier to build.

This does **not** eliminate all GUI risk. Building a smooth drag-and-drop, connectable-node canvas in PyQt is still real, non-trivial engineering — it's just a *well-documented and widely solved* class of problem rather than a bespoke real-time simulation engine.

---

## 3. Technical Feasibility (Verified)

### 3.1 The canvas is buildable with standard, documented PyQt APIs
PyQt's Graphics View framework (`QGraphicsScene`, `QGraphicsView`, `QGraphicsItem`) is specifically designed for exactly this kind of application: it's commonly used for data visualization, mapping applications, and 2D design/dashboard tools, and drag-and-drop is a built-in capability that can be turned on with a single item flag rather than hand-rolled.[^1] Multiple current, actively maintained tutorials walk through building a drag-and-drop panel-to-canvas editor — dragging icons from a side panel onto a canvas and repositioning them freely — explicitly comparing the pattern to diagramming and flowchart tools.[^2] Qt's own official examples go further, demonstrating drag-and-drop within a custom `QGraphicsItem` subclass combined with Qt's Animation Framework,[^3] and Qt's documentation treats drag-and-drop as a first-class part of the Graphics View event system, with dedicated event objects forwarded from the view down to the scene.[^4]

**Conclusion:** the canvas is not a research problem for the team — it's an implementation problem with strong existing references. This meaningfully de-risks Developer 1's workload relative to the "High" risk rating a from-scratch real-time simulator would carry.

### 3.2 The routing/algorithm layer does not need to be built from scratch
For Style B, the core "non-trivial algorithm" requirement is satisfied by shortest-path/graph-traversal logic (Dijkstra), subnet-membership logic, and firewall rule matching. Python's `networkx` library provides production-grade, well-tested implementations of this out of the box — its simplified shortest-path interface defaults to Dijkstra's algorithm for weighted graphs and supports both single-source and single-pair queries,[^5] including a dedicated `dijkstra_path` function that returns the shortest weighted path between two specified nodes.[^6] Prior student-project repositories demonstrate this exact pattern: building a weighted graph from real data and applying Dijkstra's algorithm to recommend routes, then visualizing the result with NetworkX and Matplotlib.[^7]

**Implication for scope:** the team does not need to implement Dijkstra's algorithm by hand (though doing so is a reasonable stretch goal to demonstrate algorithmic understanding to a grader). The "non-trivial" academic value can instead be concentrated on the parts that are genuinely novel to this project: subnet-membership determination, next-hop/routing-table resolution across multiple routers, and top-down firewall rule evaluation (which has no off-the-shelf library and must be designed by the team) — this is actually a *better* signal of original engineering work than reimplementing a textbook algorithm.

### 3.3 Persistence and cross-platform concerns are low-risk
Saving/loading a topology as JSON and logging simulation history in SQLite are both pure-Python, dependency-light, and behave identically on Windows and Linux — unlike the LiDAR-hardware idea evaluated elsewhere in this document set, NetSim (in either style) has no OS-specific driver or hardware dependency.

---

## 4. Revised Requirements Alignment

| Requirement | How NetSim (Style B) satisfies it |
|---|---|
| **GUI** | `QGraphicsScene`-based canvas: drag-and-drop device placement, click-to-connect wiring, properties panel, console/log panel |
| **Persistent data layer** | JSON for topology save/load; SQLite for simulation history and firewall-rule sets |
| **Non-trivial algorithm** | Graph traversal/shortest path (Dijkstra via NetworkX or custom), subnet math, firewall rule evaluation engine |
| **Cross-platform** | Pure Python + PyQt + SQLite; no hardware or OS-specific drivers |
| **Domain fit** | Directly satisfies Cybersecurity (firewall rule modeling) and has strong Networking/CS-education value |

---

## 5. Suggested Developer Split (3 devs, 15 weeks)

| Developer | Owns | Does *not* own |
|---|---|---|
| **Dev 1 — Canvas & UI** | Device placement, drag-and-drop, wiring, properties panel, console/log rendering, path highlighting | Any routing/firewall logic — reads/writes only a shared graph data structure |
| **Dev 2 — Simulation Engine** | Dijkstra/shortest-path routing, subnet calculation, firewall rule matching (iptables-style top-down evaluation), `SimulationResult` object (hops, pass/fail, log) | GUI code — engine should be independently testable/importable with no PyQt dependency |
| **Dev 3 — Persistence & UX** | JSON topology save/load, SQLite simulation-history logging, device-profile data model (Router vs Switch vs PC vs Firewall attributes), packaging/cross-platform testing | Core routing algorithm internals |

A rough 15-week allocation:
- **Weeks 1–3:** Architecture design, data model for devices/graph, skeleton canvas with static (non-draggable) icons, skeleton simulation engine operating on hardcoded test graphs.
- **Weeks 4–7:** Working drag-and-drop + wiring; subnet math and single-router Dijkstra routing; JSON save/load.
- **Weeks 8–10:** Multi-router routing tables, firewall rule engine, SQLite logging, path-highlighting UI, console log panel.
- **Weeks 11–13:** Integration, misconfiguration detection (e.g., no gateway between subnets), polish, error handling, cross-platform testing.
- **Weeks 14–15:** Buffer, testing, documentation, demo rehearsal.

---

## 6. Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Team underestimates PyQt canvas learning curve | Medium | Medium | Budget weeks 1–3 explicitly for a canvas spike/prototype before committing to full feature scope; the tutorials referenced in §3.1 provide a direct starting template |
| Scope creep (more device types, more protocols, attack simulations) | High | High | Freeze an MVP device list (Router, Switch, PC, Server, Firewall) before week 4; treat additional device types as stretch goals only |
| Firewall/routing engine bugs produce incorrect-but-plausible results | Medium | Medium | Unit-test the engine independently of the GUI (enabled by Dev 2's engine having no PyQt dependency) using known network scenarios with known-correct answers |
| Integration risk between three independently developed components | Medium | Medium | Agree on the shared graph data structure / `SimulationResult` schema by week 2, before parallel work begins |
| "Cool factor" perceived as lower than a real-time animated version | Low–Medium | Low | The misconfiguration → fix → firewall-block → success demo flow (see §7) is visually compelling without animation |

**Overall risk: Medium** — a meaningful reduction from a real-time-animated version of the same idea (which would be High risk), and comparable to or slightly higher than a lower-scope idea like a password manager, but with substantially more visual and academic demonstration value.

---

## 7. Demonstration Flow

A concrete, low-risk demo sequence that exercises every required subsystem:

1. Drag two PCs, a switch, and a router onto the canvas and wire them (canvas + persistence).
2. Click "Simulate" with no gateway configured — the console reports a routing failure due to a subnet mismatch (subnet logic).
3. Configure gateways correctly and re-simulate — the path highlights successfully (routing engine).
4. Add a firewall device with a rule blocking a specific port; simulate again — the packet is dropped, and the firewall highlights differently (firewall engine).
5. Remove or edit the rule; simulate a final time — the packet succeeds end-to-end (full pipeline).

This sequence takes well under two minutes to demo, requires no animation, and directly demonstrates subnetting knowledge, routing-table logic, and firewall rule evaluation — the three algorithmic pillars of the project.

---

## 8. Balanced Verdict

**Strengths**
- Strong, direct fit for the Cybersecurity/Networking domain requirement.
- Genuinely non-trivial, original algorithmic work (firewall engine, multi-hop subnet/routing logic) that goes beyond "call a library function."
- No hardware dependency and no OS-specific risk, unlike some other candidate ideas.
- High visual/demo appeal relative to its implementation cost, once real-time animation is dropped.
- Clean, largely parallelizable three-developer split with low coupling between subsystems.
- Verified, well-documented technical building blocks exist for both the canvas (PyQt Graphics View tutorials and Qt's own examples) and the algorithmic core (NetworkX's Dijkstra implementation), meaning the team is not working from a blank page on either front.

**Weaknesses / open risks**
- The canvas is still the most time-consuming subsystem and the one most sensitive to PyQt inexperience; a team with zero prior Qt/GUI-framework exposure should budget real prototype time before assuming Style B removes all GUI risk.
- The firewall-rule-evaluation engine and multi-router routing-table logic have no drop-in library and must be designed and tested carefully by the team — this is where most remaining schedule risk lives.
- Scope discipline is required: it is easy to keep adding device types, protocols, or "attack simulation" features that were not in the original MVP.
- Compared to a lower-complexity idea (e.g., a productivity tracker), NetSim asks more of the team's time-management and integration discipline, even in its simplified form.

**Overall assessment:** With the Style B ("schematic simulator") architecture, NetSim moves from a **High-risk** to a **Medium-risk** project — a credible first-choice option for a team willing to invest early time in a PyQt canvas prototype and a disciplined MVP scope, and arguably the strongest of the evaluated ideas in terms of combined visual demo impact and depth of original algorithmic work.

---

*This document consolidates the original project-idea comparison, the "Multisim-style" architectural reframing discussion, and independent verification of the underlying PyQt/NetworkX technical claims via current documentation and tutorials (retrieved September 2026).*

---

## Sources

[^1]: [PyQt5 QGraphics Framework Tutorial — QGraphicsView 2D Vector Graphics in Python](https://www.pythonguis.com/tutorials/pyqt-qgraphics-vector-graphics/), PythonGUIs
[^2]: [Drag & Drop SVG Into QGraphicsScene — PyQt6 & PySide6 Tutorial](https://www.pythonguis.com/faq/how-to-drag-drop-svg-elements/), PythonGUIs
[^3]: [Drag and Drop Robot Example, Qt Widgets 5.7](https://stuff.mit.edu/afs/athena/software/texmaker_v5.0.2/qt57/doc/qtwidgets/qtwidgets-graphicsview-dragdroprobot-example.html), Qt Documentation
[^4]: [QGraphicsSceneEvent — PySide6 Documentation](https://doc.qt.io/qtforpython-6.7/PySide6/QtWidgets/QGraphicsSceneEvent.html), Qt Documentation
[^5]: [Shortest Paths — NetworkX Documentation](https://networkx.org/documentation/stable/reference/algorithms/shortest_paths.html)
[^6]: [dijkstra_path — NetworkX Documentation](https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.shortest_paths.weighted.dijkstra_path.html)
[^7]: [DSA-PROJECT: EV Charging Station Route Finder (Dijkstra + NetworkX)](https://github.com/Pusnikai/DSA-PROJECT), GitHub
