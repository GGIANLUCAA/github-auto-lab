# Supplier CSV monitor
Manual workflow: Actions > Supplier CSV monitor > Run workflow (Android browser supported).
Read-only public downloads, one request per official CSV and one robots.txt check; no recurring jobs. Reports expose aggregate counts only. No account or API credentials.
Local private baseline: python3 supplier_csv_monitor.py --output snapshot.json
Later: python3 supplier_csv_monitor.py --baseline snapshot.json --output next.json
Optionally provide downloaded files with --catalog-file FILE --inventory-file FILE. Do not commit snapshots: supplier records may be commercially sensitive.
Price without an explicit currency is not a verified cost. Missing records are not stockouts, and conflicting/invalid rows block comparisons. A snapshot on its own does not detect historical changes.

## Verified run (2026-12-30)

[Run 52645735016](https://github.com/GGIANLUCAA/github-auto-lab/actions/runs/52645735016) downloaded and parsed both public CSVs. Four fixture tests passed. Catalog: 3,653 rows, 3,650 validated SKU records, one conflicting SKU excluded. Inventory: 5,507 rows, 1,611 validated SKU records, 3,894 missing quantities and two negative quantities excluded. 1,537 SKU records matched between verified sets. The workflow intentionally reports failure for partial validation, not a fully trustworthy inventory. No missing or invalid values are interpreted as zero. Comparisons in partial feeds only use validated overlapping SKU records; no new/disappeared item notifications. Vendor-side currency was not provided in the CSV. No actual historical delta has yet been verified; snapshots must be kept locally and compared over time. Workflow trigger reverted to manual-only after the three one-off tests.
