from fastapi import FastAPI, Body
from pydantic import BaseModel
from typing import List, Optional
import re
import json

app = FastAPI(title="ABAP CO-PA Remediator (SAP Note 3320010)")

# ------------------------------------------------------------
# REGEX
# ------------------------------------------------------------
PAOBJNR_INITIAL_RE = re.compile(
    r"""
    (?P<full>
        (?P<var>\w+)
        \s+IS\s+(?P<negation>NOT\s+)?INITIAL
    )
    """,
    re.IGNORECASE | re.VERBOSE
)

DATA_DECL_RE = re.compile(
    r"\bDATA:\s*(?P<var>\w+)\s+TYPE\s+(?P<type>\w+)",
    re.IGNORECASE
)

CDS_FIELD_RE = re.compile(
    r"(?P<full>\bProfitabilitySegment\b)",
    re.IGNORECASE
)

# ------------------------------------------------------------
# HELPERS
# ------------------------------------------------------------
def extract_line(text: str, pos: int) -> str:
    s = text.rfind("\n", 0, pos) + 1
    e = text.find("\n", pos)
    if e == -1:
        e = len(text)
    return text[s:e].strip()

def get_line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1

def suggest_paobjnr_replacement(var: str, neg: bool) -> str:
    return f"cl_fco_copa_paobjnr=>is_initial( {var} ) = {'abap_false' if neg else 'abap_true'}"

def extract_var_types(code: str) -> dict:
    out = {}
    for m in DATA_DECL_RE.finditer(code):
        out[m.group("var").lower()] = m.group("type").lower()
    return out

def find_paobjnr_checks(code: str, vartypes: dict):
    out = []
    for m in PAOBJNR_INITIAL_RE.finditer(code):
        var = m.group("var")
        if vartypes.get(var.lower()) != "rkeobjnr":
            continue
        neg = bool(m.group("negation"))
        out.append({
            "span": m.span("full"),
            "var": var,
            "neg": neg,
            "suggestion": suggest_paobjnr_replacement(var, neg),
            "line": extract_line(code, m.start())
        })
    return out

def find_cds_field_usage(code: str):
    out = []
    for m in CDS_FIELD_RE.finditer(code):
        out.append({
            "span": m.span("full"),
            "line": extract_line(code, m.start()),
            "suggestion": "Replace 'ProfitabilitySegment' with 'ProfitabilitySegment_2'"
        })
    return out

# ------------------------------------------------------------
# MODELS (REFERENCE FORMAT)
# ------------------------------------------------------------
class Finding(BaseModel):
    prog_name: Optional[str] = None
    incl_name: Optional[str] = None
    types: Optional[str] = None
    blockname: Optional[str] = None
    starting_line: Optional[int] = None
    ending_line: Optional[int] = None
    issues_type: Optional[str] = None
    severity: Optional[str] = None
    message: Optional[str] = None
    suggestion: Optional[str] = None
    snippet: Optional[str] = None

class Unit(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: Optional[str] = None
    code: Optional[str] = ""
    findings: Optional[List[Finding]] = None

# ------------------------------------------------------------
# CORE SCAN
# ------------------------------------------------------------
def scan_unit(unit: Unit):
    src = unit.code or ""
    findings = []

    vartypes = extract_var_types(src)
    paobj = find_paobjnr_checks(src, vartypes)
    cds = find_cds_field_usage(src)

    # PAOBJNR replacement
    for m in paobj:
        findings.append(Finding(
            prog_name=unit.pgm_name,
            incl_name=unit.inc_name,
            types=unit.type,
            blockname=unit.name,
            starting_line=get_line_no(src, m["span"][0]),
            ending_line=get_line_no(src, m["span"][0]),
            issues_type="CO_PA_PAOBJNR_Check",
            severity="error",
            message="Usage of IS INITIAL / IS NOT INITIAL for PAOBJNR is obsolete.",
            suggestion=m["suggestion"],
            snippet=m["line"]
        ))

    # CDS field replacement
    for m in cds:
        findings.append(Finding(
            prog_name=unit.pgm_name,
            incl_name=unit.inc_name,
            types=unit.type,
            blockname=unit.name,
            starting_line=get_line_no(src, m["span"][0]),
            ending_line=get_line_no(src, m["span"][0]),
            issues_type="CO_PA_CDS_Field_Replacement",
            severity="error",
            message="Deprecated CDS field ProfitabilitySegment used.",
            suggestion=m["suggestion"],
            snippet=m["line"]
        ))

    out = unit.model_dump()
    out["findings"] = [f.model_dump() for f in findings]
    return out

# ------------------------------------------------------------
# ENDPOINTS — ALWAYS TWO (A)
# ------------------------------------------------------------
@app.post("/remediate-array")
async def remediate_copa_array(units: List[Unit] = Body(...)):
    res = []
    for u in units:
        obj = scan_unit(u)
        if obj["findings"]:
            res.append(obj)
    return res

@app.post("/remediate")
async def remediate_copa(unit: Unit = Body(...)):
    return scan_unit(unit)
