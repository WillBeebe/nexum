"""Build the static Nexum site. No network, Go toolchain or third-party packages."""
from dataclasses import dataclass
from hashlib import sha256
from html import escape
from pathlib import Path
import shutil


ROOT = Path(__file__).resolve().parent
ASSETS = (
    "style.css",
    "site.js",
    "agents.md",
    "favicon.png",
    "favicon.ico",
    "vercel.json",
    "engineering.html",
    "tokens.css",
    "shell.css",
    "blueprint.css",
    "ecosystem.js",
)
SOURCE = "https://github.com/WillBeebe/nexum/tree/v3.5.0"
# Fixed public fixtures from examples/coordination, never runtime observations.
PATCH = '{"max_attempts":3}'
WINDOW = "Monday 16:00 UTC"
SAFETY = "No rollback snapshot is referenced in staging"
DECISION = f"Hold {WINDOW} release until rollback readiness is independently verified"


@dataclass(frozen=True)
class Step:
    key: str
    label: str
    state: str
    title: str
    summary: str
    detail: str
    api: str
    field: str
    value: str
    slot: str = ""
    artifact: str = ""


STEPS = (
    Step("plan", "Release plan", "Signed", "One goal, three tasks",
         "Check the patch, find a shared window and verify that staging can roll back.",
         "The planner signs a goal and adds three independent tasks. Each task names its required output and acceptance criteria. A worker must hold the current lease to finalize its result.",
         "GoalSpec · TaskSpec", "Required checks", "Patch, window, rollback"),
    Step("patch", "Retry policy", "Accepted", "The replacement worker passes review",
         "The first worker lost its lease. Only the new attempt can supply the reviewed retry policy.",
         "The first worker tries to finalize after losing the lease. Finalize rejects that stale claim. A witness checks the replacement’s configuration against the allowed range of one to three attempts.",
         "CoordinationStore.Finalize", "Stale claim", "ErrTaskStale", "config", PATCH),
    Step("window", "Release window", "Accepted", "Both teams can release on Monday",
         "The two schedules overlap at 16:00 UTC. A witness checks the proposed window against both.",
         "The worker tries three candidate times. The witness checks the returned bytes and confirms that both schedules include Monday at 16:00 UTC. The team can use this time in its recommendation.",
         "WitnessReview", "Matches", "2 of 2 schedules", "window", WINDOW),
    Step("safety", "Rollback check", "Incomplete", "Rollback readiness is still unknown",
         "The review deadline passed. The observation survives, but it cannot authorize deployment.",
         "Staging references no rollback snapshot. The required witness is unavailable at the return deadline. The planner closes the attempt as incomplete. A task requiring accepted safety evidence cannot start.",
         "IncompleteReturn", "Deployment dependency", "Blocked", "observation", SAFETY),
    Step("decision", "Decision", "Hold", "Hold the release",
         "Two checks passed. Rollback readiness still needs an independent review.",
         "A separate task explicitly accepts the incomplete observation as input. It verifies all three handoffs and recommends holding the release. The witness approves that recommendation. No deployment runs.",
         "VerifyTaskHandoff", "Accepted output", "Recommendation · 3 verified handoffs", "recommendation", DECISION),
)


def records():
    for i, step in enumerate(STEPS):
        artifact = ""
        if step.artifact:
            data = step.artifact.encode("utf-8")
            digest = sha256(data).hexdigest()
            artifact = f"""
              <div class="artifact" data-size="{len(data)}" data-digest="{digest}">
                <label for="bytes-{step.key}">Output · {step.slot}</label>
                <textarea id="bytes-{step.key}" rows="{2 if len(data) > 35 else 1}" spellcheck="false"
                  maxlength="2048" aria-describedby="byte-help">{escape(step.artifact)}</textarea>
                <div class="hash">SHA-256 · {len(data)} bytes <code>{digest}</code></div>
                <div class="check actions interactive">
                  <button class="small" type="button" data-check>Check bytes</button>
                  <button class="plain" type="button" data-reset>Reset</button>
                  <span role="status"></span>
                </div>
              </div>"""
        yield f"""
          <article id="record-{step.key}" data-record="{step.key}">
            <div class="between"><span class="eyebrow">Record 0{i+1} / 05</span>
              <span class="status {step.key}">{step.state}</span></div>
            <h2>{step.title}</h2><p>{step.detail}</p>
            <dl><dt>Go API</dt><dd>{step.api}</dd><dt>{step.field}</dt><dd>{step.value}</dd></dl>
            {artifact}
          </article>"""


def wires():
    # The three bundles share two endpoints. Their centers align with the
    # task buttons for every panel width through the SVG coordinate system.
    for y, name in ((58, "patch"), (160, "window"), (262, "safety")):
        yield f'<g class="branch {name}">'
        for i in range(-10, 11):
            spread = i * 4
            path = (f"M 0 160 C 156 {160 + spread} 185 {y - spread} 378 {y} "
                    f"M 622 {y} C 815 {y + spread} 844 {160 - spread} 1000 160")
            yield f'<path d="{path}" opacity="{".82" if i == 0 else ".28"}"/>'
        yield "</g>"


def engraving():
    # A family of rounded, interlocking diamonds for the guide.
    for x, color in ((189, "violet"), (323, "jade")):
        yield f'<g class="{color}">'
        for i in range(27):
            r = 152 - i * 3
            yield (f'<rect x="{-r * .70:.1f}" y="{-r * .70:.1f}" width="{r * 1.4:.1f}" '
                   f'height="{r * 1.4:.1f}" rx="{r * .28:.1f}" '
                   f'transform="translate({x} 160) rotate({45 + i * 1.85:.2f})"/>')
        yield "</g>"


def build(out):
    page = (ROOT / "index.html").read_text(encoding="utf-8")
    replacements = {
        "WIRES": "".join(wires()),
        "ENGRAVING": "".join(engraving()),
        "RECORDS": "".join(records()),
        "AGENT_INSTRUCTIONS": escape((ROOT / "agents.md").read_text(encoding="utf-8")),
        "TIMELINE": "".join(
            f'<a href="#inspector/{s.key}" data-step="{s.key}"><i></i><span>{s.label}'
            f'<small>{s.state}</small></span></a>' for s in STEPS),
        "CAPTIONS": "".join(
            f'<p data-caption="{s.key}"><strong>{s.title}.</strong> {s.summary}</p>' for s in STEPS),
        "SOURCE": SOURCE,
    }
    for name, content in replacements.items():
        marker = "{{" + name + "}}"
        if page.count(marker) != 1:
            raise ValueError(f"Expected one {name} placeholder")
        page = page.replace(marker, content)
    out.mkdir(exist_ok=True)
    if any(p.name not in (*ASSETS, "index.html") or p.is_symlink() for p in out.iterdir()):
        raise ValueError("Use a clean output directory for the static site")
    (out / "index.html").write_text(page, encoding="utf-8")
    for name in ASSETS:
        shutil.copyfile(ROOT / name, out / name)


if __name__ == "__main__":
    build(ROOT / "dist")
    print("Built site/dist")
