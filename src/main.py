import argparse
import json
from pathlib import Path

from src.parser import parse_logs
from src.detection_engine import detect_threats
from src.ai_analyzer import analyze_events
from src.report_generator import generate_report


def run_pipeline(input_file: str, output_file: str) -> dict:
    print("[1/4] Parsing security logs...")
    events = parse_logs(input_file)
    print(f"      Parsed events: {len(events)}")

    print("[2/4] Detecting threats...")
    findings = detect_threats(events)
    print(f"      Threat findings: {len(findings)}")

    print("[3/4] Running AI analysis...")
    ai_analysis = analyze_events(findings)
    print(f"      AI results: {len(ai_analysis)}")

    print("[4/4] Generating report...")
    report = generate_report(events, findings, ai_analysis)

    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as report_file:
        json.dump(report, report_file, indent=4)

    print("\nPipeline completed.")
    print(f"Events: {report['total_events']}")
    print(f"Findings: {report['total_findings']}")
    print(f"Report saved to: {output_path}")

    return report


def main():
    parser = argparse.ArgumentParser(
        description="AI Security Log Analysis Assistant"
    )
    parser.add_argument(
        "--input",
        default="data/ssh_bruteforce.jsonl",
        help="Input JSONL security log file"
    )
    parser.add_argument(
        "--output",
        default="reports/security_report.json",
        help="Output JSON report path"
    )

    args = parser.parse_args()
    run_pipeline(args.input, args.output)


if __name__ == "__main__":
    main()
