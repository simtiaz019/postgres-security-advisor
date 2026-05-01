# PostgreSQL Security Advisor

This folder contains a PostgreSQL security audit script that connects to a target database, checks for common security weaknesses, and generates a readable HTML report with recommended patches.

The report also performs an online lookup against official PostgreSQL security and versioning pages to identify vulnerabilities that still affect the detected database version, including CVE, affected/fixed versions, mitigation plan, and PostgreSQL documentation links.

## What The Report Contains

The generated HTML report is intended to answer three practical questions for the user:

1. What is the current security posture of the target PostgreSQL database?
2. What are the main weaknesses or misconfigurations that need to be fixed?
3. Which official PostgreSQL vulnerabilities still affect the detected version, and what is the mitigation path?

The report includes:

- Database summary: database name, current user, detected PostgreSQL version, report generation time, connection source, and HBA file path.
- Severity summary: count of `critical`, `high`, `medium`, and `low` findings, plus the number of major CVEs matched to the detected version.
- Local security findings: each finding contains the issue, why it matters, evidence collected from the database, and the recommended SQL/configuration patch.
- Patch benefit: every finding explains what security problem the patch solves so the reader understands the value of the remediation.
- Official PostgreSQL vulnerabilities: matched CVEs for the detected version, affected branch, fixed version, fix publication date, mitigation plan, and official PostgreSQL links.
- Exposure notes: practical notes for cases such as client-only issues or extension-specific issues.
- Checks without findings: checks that ran successfully and did not detect a problem.
- Skipped checks: checks that could not be completed, along with the exact reason.
- JSON companion output: the same result set is also written in JSON for automation or archival use.

## Confidence For The User

The report is designed so that a DBA, auditor, or manager can quickly understand:

- What was checked
- What was found
- How severe each issue is
- What exact action is recommended
- Which PostgreSQL version-specific CVEs still apply
- Which official PostgreSQL page to review for each vulnerability

This means the user receives both an operational remediation view and an official-vulnerability view in the same report.

## Usage

Use the local advisor config file in this folder:

```powershell
python Scripts\Security_Advisor\postgres_security_advisor.py
```

Specify a database key if the config has more than one entry:

```powershell
python Scripts\Security_Advisor\postgres_security_advisor.py --database-key datalake
```

Use explicit connection values:

```powershell
python Scripts\Security_Advisor\postgres_security_advisor.py --host 127.0.0.1 --port 5432 --dbname postgres --user postgres --password secret
```

Use a DSN:

```powershell
python Scripts\Security_Advisor\postgres_security_advisor.py --dsn "host=127.0.0.1 port=5432 dbname=postgres user=postgres password=secret"
```

Set a custom output folder:

```powershell
python Scripts\Security_Advisor\postgres_security_advisor.py --output-dir Scripts\Security_Advisor\reports\latest
```

The script writes:

- `postgres_security_advisor_report.html`
- `postgres_security_advisor_report.json`

For the online vulnerability section to work, the machine running the script must be able to reach `postgresql.org`.

## Sample Output

A dummy HTML report is included so users can see the expected output format before running the script against a real database:

```text
Scripts/Security_Advisor/dummy_postgres_security_advisor_report.html
```

This sample report is illustrative only. It does not represent a live scan result.

## Config File

Default config path:

```text
Scripts/Security_Advisor/security_advisor_config.json
```

The JSON file contains both database connection details and runtime settings such as:

- `postgresql_security_base`
- `postgresql_versioning_url`
- `http_user_agent`

## Typical Workflow

1. Update `security_advisor_config.json` with the correct database entry and settings.
2. Run the script.
3. Open the generated HTML report.
4. Review critical and high findings first.
5. Review the official PostgreSQL vulnerability section and compare the detected version with the fixed version.
6. Apply patches or configuration changes in a controlled change window.
