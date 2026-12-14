"""Convert every Sigma rule in detections/sigma/ to Splunk SPL.

Writes one UTF-8 (no BOM, LF) .spl file per rule into detections/splunk/.
Run from the repo root:  python scripts/build_spl.py
CI runs it too and fails if the committed SPL is out of date.

"""
from pathlib import Path

import yaml
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.processing.pipeline import ProcessingPipeline
from sigma.backends.splunk import SplunkBackend

ROOT = Path(__file__).resolve().parent.parent
SIGMA_DIR = ROOT / "detections" / "sigma"
OUT_DIR = ROOT / "detections" / "splunk"
PIPELINE = ROOT / "detections" / "pipelines" / "hybrid_soc_lab.yml"


def load_index() -> dict[str, tuple[Path, list[str]]]:
    """name -> (file, names of the rules it references)"""
    index = {}
    for path in sorted(SIGMA_DIR.rglob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        deps = doc.get("correlation", {}).get("rules", [])
        index[doc["name"]] = (path, deps)
    return index


def closure(name: str, index) -> list[Path]:
    seen, stack = [], [name]
    while stack:
        n = stack.pop()
        if n in seen:
            continue
        seen.append(n)
        stack.extend(index[n][1])
    return [index[n][0] for n in seen]


def main() -> None:
    pipeline = ProcessingPipeline.from_yaml(PIPELINE.read_text(encoding="utf-8"))
    index = load_index()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for old in OUT_DIR.glob("*.spl"):
        old.unlink()

    for name in index:
        collection = SigmaCollection.load_ruleset(closure(name, index))
        collection.resolve_rule_references()
        rule = next(r for r in collection if r.name == name)
        kind = "correlation" if isinstance(rule, SigmaCorrelationRule) else "base"
        queries = SplunkBackend(pipeline).convert(collection)
        header = f"```{rule.title} | {kind} | generated from Sigma, do not edit```\n"
        body = "\n".join(q.strip() for q in queries) + "\n"
        (OUT_DIR / f"{name}.spl").write_text(header + body, encoding="utf-8", newline="\n")
        print(f"{kind:12} {name}")


if __name__ == "__main__":
    main()
