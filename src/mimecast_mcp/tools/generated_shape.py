# Copyright 2026 MSPbots.ai
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Answer shaping for the generated Mimecast tools.

Legacy endpoints (/api/...) page through the request body (meta.pagination), so the generic "use page_token" hint does not
apply to them; their cut answers say how to read the next page. Text answers (CSV, feeds) are returned as capped text.
"""
import csv
import io
import json
import re
from typing import Any

from . import generated as G

_LEGACY_HINT = ("send meta.pagination.pageSize (smaller) and meta.pagination.pageToken in the body; "
                "the next token is meta.pagination.next in the answer")


def _held_name(name: str) -> bool:
    n = re.sub(r"[\s-]+", "_", name.strip().lower())
    return n in G.DROP_FIELDS or bool(G.DROP_PATTERN.search(n))


def _drop_columns(text: str) -> str:
    """Remove withheld columns from a CSV answer; other text is left as it is."""
    head = text.split("\n", 1)[0]
    if "," not in head or "<" in head:
        return text
    try:
        rows = list(csv.reader(io.StringIO(text)))
    except csv.Error:
        return text
    if not rows:
        return text
    keep = [i for i, h in enumerate(rows[0]) if not _held_name(h)]
    if len(keep) == len(rows[0]):
        return text
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    for r in rows:
        w.writerow([r[i] for i in keep if i < len(r)])
    return out.getvalue()


def shape(op: dict, kw: dict, data: Any) -> str | None:
    text = data if isinstance(data, str) else data.get("raw_response") if isinstance(data, dict) and set(data) == {"raw_response"} else None
    if isinstance(text, str):  # CSV or a feed: not JSON
        if op["name"] not in G.SECRET_TOOLS:
            text = _drop_columns(text)
        if len(text) > G.MAX_CHARS:
            return json.dumps({"truncated": True, "content": text[:G.MAX_CHARS],
                               "note": "The answer was cut to fit; narrow the request (dates, filters) to read the rest."}, ensure_ascii=False)
        return json.dumps({"content": text}, ensure_ascii=False)
    if op["name"] in G.SECRET_TOOLS or not op["path"].startswith("/api/"):
        return None  # secret tools render unstripped in the registrar; other endpoints use the generic hint
    generic = G._more_hint(frozenset(p["py"] for p in op["params"]))
    return G.render(data, frozenset(p["py"] for p in op["params"])).replace(generic, _LEGACY_HINT)
