"""Build a self-contained, print-ready HTML version of the NGAO SOC guide."""

from __future__ import annotations

import base64
import mimetypes
import re
from pathlib import Path

import markdown2


DOCS_DIR = Path(__file__).resolve().parent
SOURCE = DOCS_DIR / "USER_GUIDE.md"
OUTPUT = DOCS_DIR / "NGAO_SOC_User_Guide.html"


def embed_image(match: re.Match[str]) -> str:
    prefix, source, suffix = match.groups()
    if source.startswith(("data:", "http://", "https://")):
        return match.group(0)
    image_path = (DOCS_DIR / source).resolve()
    if not image_path.is_file():
        raise FileNotFoundError(f"Documentation image not found: {image_path}")
    mime = mimetypes.guess_type(image_path.name)[0] or "application/octet-stream"
    encoded = base64.b64encode(image_path.read_bytes()).decode("ascii")
    return f'{prefix}data:{mime};base64,{encoded}{suffix}'


markdown_text = SOURCE.read_text(encoding="utf-8")
body = markdown2.markdown(
    markdown_text,
    extras=["fenced-code-blocks", "tables", "header-ids", "strike", "task_list"],
)
body = re.sub(r'(<img\s+[^>]*src=")([^"]+)("[^>]*>)', embed_image, body)

html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NGAO SOC User Guide</title>
<style>
  :root {{ --navy:#081426; --navy2:#10243d; --cyan:#00b8d4; --amber:#f5b942;
           --ink:#17243a; --muted:#5d6b7d; --line:#d5e0ea; --soft:#eef6fa; }}
  * {{ box-sizing:border-box; }}
  @page {{ size:A4; margin:17mm 16mm 18mm; }}
  html {{ font-size:10.5pt; }}
  body {{ margin:0; color:var(--ink); font-family:"Segoe UI",Arial,sans-serif;
          line-height:1.52; background:white; }}
  body::before {{ content:"NGAO SOC  •  USER GUIDE"; display:block; margin:-7mm 0 8mm;
                  color:#65768a; font-size:7.5pt; font-weight:700; letter-spacing:1.6px;
                  border-bottom:1px solid var(--line); padding-bottom:3mm; }}
  h1 {{ color:var(--navy); font-size:29pt; line-height:1.05; margin:5mm 0 4mm;
        letter-spacing:-.7px; border-bottom:4px solid var(--cyan); padding-bottom:5mm; }}
  h1 + p {{ color:var(--muted); }}
  h2 {{ color:var(--navy); font-size:20pt; line-height:1.15; margin:0 0 6mm;
        padding-bottom:2.5mm; border-bottom:2px solid var(--cyan); break-after:avoid;
        page-break-before:always; }}
  h2:first-of-type {{ page-break-before:always; }}
  h3 {{ color:#075d75; font-size:13.5pt; margin:7mm 0 2.5mm; break-after:avoid; }}
  h4 {{ color:var(--navy2); font-size:11pt; margin:5mm 0 2mm; break-after:avoid; }}
  p {{ margin:0 0 3.3mm; }}
  ul,ol {{ margin:2mm 0 4mm; padding-left:7mm; }}
  li {{ margin:1.1mm 0; }}
  strong {{ color:var(--navy); }}
  a {{ color:#007e9a; text-decoration:none; }}
  blockquote {{ margin:4mm 0; padding:3mm 5mm; background:var(--soft);
                border-left:4px solid var(--cyan); color:var(--navy2); }}
  hr {{ border:0; border-top:1px solid var(--line); margin:7mm 0; }}
  table {{ width:100%; border-collapse:collapse; margin:4mm 0 6mm; font-size:9.2pt;
           break-inside:avoid; }}
  thead {{ display:table-header-group; }}
  th {{ background:var(--navy2); color:white; text-align:left; font-weight:700; }}
  th,td {{ border:1px solid #c8d6e2; padding:2.2mm 2.8mm; vertical-align:top; }}
  tbody tr:nth-child(even) {{ background:#f4f8fb; }}
  code {{ font-family:Consolas,"Courier New",monospace; color:#075d75; background:#edf4f7;
          border-radius:3px; padding:.2mm 1mm; }}
  pre {{ background:var(--navy); color:#d6f7ff; border-left:4px solid var(--cyan);
         padding:4mm; border-radius:4px; overflow-wrap:anywhere; white-space:pre-wrap;
         break-inside:avoid; }}
  pre code {{ color:inherit; background:transparent; padding:0; }}
  img {{ display:block; max-width:100%; max-height:205mm; width:auto; height:auto;
         object-fit:contain; margin:6mm auto 8mm; border-radius:5px; break-inside:avoid; }}
  img[alt="NGAO SOC logo"] {{ max-width:42mm; max-height:42mm; border:1px solid var(--line);
                              padding:2mm; background:white; }}
  img[alt*="architecture"] {{ max-height:180mm; }}
  img[alt*="login screen"] {{ max-height:195mm; box-shadow:0 2mm 6mm #0b1c2b33; }}
  #contents + ol {{ columns:2; column-gap:12mm; padding:6mm 8mm; background:#f3f8fb;
                   border:1px solid var(--line); border-radius:5px; }}
  #contents + ol li {{ break-inside:avoid; margin:1.8mm 0; }}
  #document-maintenance {{ border-top:2px solid var(--amber); padding-top:4mm; }}
  @media print {{
    h2, h3, h4 {{ orphans:3; widows:3; }}
    p, li {{ orphans:3; widows:3; }}
    a {{ color:inherit; }}
  }}
</style>
</head>
<body>
{body}
</body>
</html>
"""

OUTPUT.write_text(html, encoding="utf-8")
print(f"Built {OUTPUT} ({OUTPUT.stat().st_size:,} bytes)")
