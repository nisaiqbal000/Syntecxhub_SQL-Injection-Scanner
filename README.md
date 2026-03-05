# SQL Injection Scanner

Educational SQL injection vulnerability scanner for authorized penetration testing.

## ⚠️ Legal Notice

**ONLY use this tool on:**
- Your own applications
- DVWA (Damn Vulnerable Web Application)
- Explicitly authorized targets
- Local test environments

**Unauthorized testing is illegal and unethical.**

## Features

✅ Probes web forms for SQL injection vulnerabilities
✅ 13+ common SQL injection payloads
✅ Detects 19+ SQL error patterns (MySQL, PostgreSQL, Oracle, SQLite, MSSQL)
✅ Concurrent testing with ThreadPoolExecutor (3 workers)
✅ Rate limiting (0.5s delay between requests)
✅ Comprehensive logging to file and console
✅ Target authorization validation
✅ Error handling for network failures
✅ Supports GET and POST methods
✅ Tests input, textarea, and select elements

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### Basic Usage
```bash
python scan.py http://localhost/dvwa
```

### Command Line Argument
```bash
python scan.py http://testphp.vulnweb.com
```

### Edit Default Target
Modify line 246 in `scan.py`:
```python
urlToBeChecked = "http://localhost/dvwa"
```

## Output

- **Console**: Real-time scan progress and results
- **Log File**: Detailed logs saved as `sql_injection_scan_YYYYMMDD_HHMMSS.log`

## Example Output

```
2026-03-06 10:30:15 - INFO - SQL Injection Scanner - Educational/Authorized Testing Only
2026-03-06 10:30:15 - INFO - Starting SQL injection scan on: http://localhost/dvwa
2026-03-06 10:30:16 - INFO - Detected 1 forms on http://localhost/dvwa
2026-03-06 10:30:16 - INFO - Testing form 1/1 - Method: post, Action: /login.php
2026-03-06 10:30:18 - WARNING - VULNERABILITY FOUND!
2026-03-06 10:30:18 - WARNING -   URL: http://localhost/dvwa/login.php
2026-03-06 10:30:18 - WARNING -   Payload: ' OR '1'='1
2026-03-06 10:30:18 - WARNING -   Error detected: you have an error in your sql syntax
```

## Configuration

### Rate Limiting
Adjust delay in `scan.py` line 24:
```python
REQUEST_DELAY = 0.5  # seconds between requests
```

### Concurrency
Modify max_workers in `scan.py` line 203:
```python
with ThreadPoolExecutor(max_workers=3) as executor:
```

### Add Custom Payloads
Edit the payloads list in `scan.py` starting at line 180.

### Add Authorized Targets
Edit the allowed list in `scan.py` line 33:
```python
allowed = [
    "localhost",
    "127.0.0.1",
    "dvwa",
    "testphp.vulnweb.com",
    "your-custom-domain.com"
]
```

## Recommended Test Targets

1. **DVWA** - http://localhost/dvwa (requires local setup)
2. **Acunetix Test Site** - http://testphp.vulnweb.com
3. **Altoro Mutual** - http://demo.testfire.net

## Requirements

- Python 3.7+
- requests
- beautifulsoup4

## Disclaimer

This tool is for educational and authorized security testing only. The author is not responsible for misuse or damage caused by this program. Always obtain written permission before testing any system you do not own.
