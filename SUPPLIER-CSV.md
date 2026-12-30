# Supplier CSV monitor
Manual workflow: Actions > Supplier CSV monitor > Run workflow (Android browser supported).
Read-only public downloads, one request per official CSV and one robots.txt check; no recurring jobs. Reports expose aggregate counts only. No account or API credentials.
Local private baseline: python3 supplier_csv_monitor.py --output snapshot.json
Later: python3 supplier_csv_monitor.py --baseline snapshot.json --output next.json
Optionally provide downloaded files with --catalog-file FILE --inventory-file FILE. Do not commit snapshots: supplier records may be commercially sensitive.
Price without an explicit currency is not a verified cost. Missing records are not stockouts, and conflicting/invalid rows block comparisons. A snapshot on its own does not detect historical changes.
