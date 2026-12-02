from __future__ import annotations

import html
import json
from typing import Any

from ._version import __version__
from .models import SimulationReport


def report_to_dict(
    report: SimulationReport,
    *,
    include_screenshots: bool = False,
) -> dict[str, Any]:
    data = report.model_dump(mode="json")
    if not include_screenshots:
        data["baseline"].pop("screenshot_base64", None)
        data["candidate"].pop("screenshot_base64", None)
    return data


def render_json(
    report: SimulationReport,
    *,
    include_screenshots: bool = False,
) -> str:
    return json.dumps(
        report_to_dict(report, include_screenshots=include_screenshots),
        indent=2,
        ensure_ascii=False,
    )


def render_text(report: SimulationReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"header-replay {__version__} · {status}",
        f"URL: {report.url}",
        f"Duration: {report.duration_ms} ms",
        "",
        "Candidate headers:",
    ]
    for name, value in report.candidate_headers.items():
        lines.append(f"  {name}: {value}")

    lines.extend(
        [
            "",
            (
                f"Baseline: HTTP {report.baseline.status} · "
                f"{report.baseline.title!r} · {report.baseline.text_length} text chars"
            ),
            (
                f"Candidate: HTTP {report.candidate.status} · "
                f"{report.candidate.title!r} · {report.candidate.text_length} text chars"
            ),
            "",
        ]
    )

    if report.violations:
        lines.append(f"{len(report.violations)} new issue(s):")
        for violation in report.violations:
            location = violation.blocked_uri or "inline"
            directive = violation.directive or violation.source
            lines.append(f"  ✗ [{directive}] {location}")
            lines.append(f"    {violation.message}")
    else:
        lines.append("No new browser errors or CSP violations were observed.")

    if report.recommendations:
        lines.append("\nRecommendations:")
        for recommendation in report.recommendations:
            lines.append(f"  • {recommendation}")

    if report.ai_review:
        review = report.ai_review
        lines.extend(
            [
                "",
                (
                    f"AI review ({review.provider}/{review.model}): "
                    f"{review.risk} risk · safe_to_deploy={review.safe_to_deploy}"
                ),
                f"  {review.summary}",
            ]
        )
        for change in review.recommended_changes:
            lines.append(f"  • {change}")

    return "\n".join(lines)


def render_html(report: SimulationReport) -> str:
    status_class = "pass" if report.passed else "fail"
    status_label = "PASS" if report.passed else "FAIL"
    headers_html = "".join(
        f"<tr><th>{html.escape(name)}</th><td>{html.escape(value)}</td></tr>"
        for name, value in report.candidate_headers.items()
    )
    violations_html = (
        "".join(
            "<li>"
            f'<span class="tag">{html.escape(violation.directive or violation.source)}</span>'
            f"<strong>{html.escape(violation.blocked_uri or 'inline')}</strong>"
            f"<p>{html.escape(violation.message)}</p>"
            "</li>"
            for violation in report.violations
        )
        or '<li class="ok">No new browser errors or CSP violations.</li>'
    )
    recommendations_html = "".join(
        f"<li>{html.escape(item)}</li>" for item in report.recommendations
    )
    screenshots_html = _screenshots_html(report)
    ai_html = _ai_html(report)

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>header-replay · {status_label} · {html.escape(report.url)}</title>
<style>
:root {{ color-scheme: dark; --bg:#080908; --panel:#11140f; --text:#f3f4ee; --muted:#a2a59b; --acid:#c8ff3d; --violet:#ae8cff; --danger:#ff6b61; --line:#262a22; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--text); font:15px/1.6 system-ui,-apple-system,sans-serif; }}
main {{ width:min(1180px,92%); margin:0 auto; padding:48px 0 72px; }}
header {{ display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:16px; }}
h1 {{ margin:0; font-size:clamp(28px,4vw,48px); letter-spacing:-.04em; }}
.badge {{ padding:6px 14px; border-radius:999px; font-weight:700; letter-spacing:.08em; }}
.badge.pass {{ background:#c8ff3d22; color:var(--acid); }}
.badge.fail {{ background:#ff6b6122; color:var(--danger); }}
.url {{ color:var(--muted); overflow-wrap:anywhere; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(280px,1fr)); gap:16px; margin-top:28px; }}
.card {{ background:var(--panel); border:1px solid var(--line); border-radius:20px; padding:22px; }}
.card h2 {{ margin:0 0 14px; font-size:17px; }}
table {{ width:100%; border-collapse:collapse; }}
th,td {{ padding:8px 0; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; overflow-wrap:anywhere; }}
th {{ width:38%; color:var(--muted); font-weight:500; }}
ul {{ margin:0; padding:0; list-style:none; }}
li {{ padding:12px 0; border-bottom:1px solid var(--line); }}
li:last-child {{ border-bottom:0; }}
.tag {{ display:inline-block; margin-right:8px; color:var(--violet); font-family:ui-monospace,monospace; font-size:12px; }}
.ok {{ color:var(--acid); }}
.shots {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:16px; }}
.shots img {{ width:100%; border-radius:14px; border:1px solid var(--line); }}
.shots h3 {{ margin:0 0 10px; color:var(--muted); font-size:13px; text-transform:uppercase; letter-spacing:.1em; }}
.ai {{ border-color:#ae8cff55; }}
.meta {{ color:var(--muted); font-size:13px; }}
</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>header-replay</h1>
    <div class="url">{html.escape(report.url)}</div>
  </div>
  <span class="badge {status_class}">{status_label}</span>
</header>
<div class="grid">
  <section class="card"><h2>Candidate headers</h2><table>{headers_html}</table></section>
  <section class="card"><h2>Run</h2>
    <p>Baseline: HTTP {report.baseline.status} · {report.baseline.text_length} text chars</p>
    <p>Candidate: HTTP {report.candidate.status} · {report.candidate.text_length} text chars</p>
    <p class="meta">{report.duration_ms} ms · {html.escape(report.started_at)}</p>
  </section>
</div>
<div class="grid">
  <section class="card"><h2>New issues</h2><ul>{violations_html}</ul></section>
  <section class="card"><h2>Recommendations</h2><ul>{recommendations_html or '<li class="ok">No changes needed for this run.</li>'}</ul></section>
</div>
{ai_html}
<section class="card" style="margin-top:16px"><h2>Before / after</h2><div class="shots">{screenshots_html}</div></section>
</main>
</body>
</html>"""


def _screenshots_html(report: SimulationReport) -> str:
    parts = []
    for label, snapshot in (
        ("Baseline", report.baseline),
        ("Candidate", report.candidate),
    ):
        if snapshot.screenshot_base64:
            parts.append(
                f"<div><h3>{label}</h3>"
                f'<img alt="{label} screenshot" '
                f'src="data:image/png;base64,{snapshot.screenshot_base64}"></div>'
            )
    return "".join(parts) or '<p class="meta">Screenshots were not captured.</p>'


def _ai_html(report: SimulationReport) -> str:
    if not report.ai_review:
        return ""
    review = report.ai_review
    changes = "".join(
        f"<li>{html.escape(item)}</li>" for item in review.recommended_changes
    )
    return f"""
<section class="card ai" style="margin-top:16px">
  <h2>AI review · {html.escape(review.provider)}/{html.escape(review.model)}</h2>
  <p><strong>{html.escape(review.risk)} risk</strong> · safe_to_deploy={review.safe_to_deploy}</p>
  <p>{html.escape(review.summary)}</p>
  <ul>{changes}</ul>
</section>"""
