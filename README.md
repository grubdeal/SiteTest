# SiteTest

A tool for testing **your own** site:

1. **Load test** — sends a chosen number of requests and, as it runs, prints exactly where each request went and what status code came back (200, 404, 503, timeout, etc.), then a summary at the end (error rate, p50/p90/p95/p99 latency).
2. **WAF/firewall detection** — sends a set of safe "signature" requests (resembling SQLi/XSS/path traversal, etc., without any real exploitation) and shows whether your firewall blocks them.

Works the same way on **Windows**, **macOS**, and **Linux** — it's a single pure-Python file, nothing to compile.

## Screenshots

| Intro | Menu |
|---|---|
| ![Intro animation](screenshots/intro.png) | ![Menu](screenshots/menu.png) |

| Load test | WAF detection |
|---|---|
| ![Load test](screenshots/load-test.png) | ![WAF check](screenshots/waf-check.png) |

Status codes and URLs are color-coded in the live output (blue URL, green 2xx, cyan 3xx, yellow 4xx, red 5xx/connection errors):

![Colored status codes](screenshots/colored-output.png)

> ⚠️ **Important.** Sending a large number of requests is, by nature, a denial-of-service style load, even when the goal is testing rather than harm. Only use this tool **against sites you own, or that you have explicit permission to test**. Before sending any traffic, the program always asks you to confirm you own the target.

---

## What you need to install

| Component | Version | Why |
|---|---|---|
| Git | any recent version | to clone this repository |
| Python | **3.9 or newer** (3.11+ recommended) | the script is written in it |
| pip | ships with Python | to install the one dependency |
| `aiohttp` package | any current version (installed via pip) | async HTTP requests |
| `colorama` package (optional) | any current version | colored terminal intro animation on startup (the tool still works fine without it — it just skips the animation) |
| `certifi` package (optional) | any current version | provides an up-to-date CA certificate bundle so HTTPS works even if your Python install's own trust store is missing/outdated (common on some Windows setups); falls back to the system store if not installed |

- Download Git: **https://git-scm.com/downloads**
- Download Python: **https://www.python.org/downloads/**

---

## Install & run, by OS

### 🪟 Windows

1. Install Git for Windows from [git-scm.com/downloads](https://git-scm.com/downloads) (default options are fine).
2. Install Python from [python.org/downloads](https://www.python.org/downloads/) (version 3.11 or newer, 64-bit). **Make sure to check "Add python.exe to PATH"** on the first screen of the installer.
3. Open **PowerShell** or **Command Prompt**: `Win + R` → type `powershell` → Enter.
4. Check both are installed:
   ```powershell
   git --version
   python --version
   ```
5. Clone this repository and go into it:
   ```powershell
   git clone https://github.com/grubdeal/SiteTest.git
   cd SiteTest
   ```
6. Install the dependency:
   ```powershell
   pip install aiohttp colorama certifi
   ```
7. Run the interactive mode:
   ```powershell
   python sitecheck.py
   ```

### 🍎 macOS

1. Install Git — it usually comes with the Xcode Command Line Tools:
   ```bash
   xcode-select --install
   ```
   Or via [Homebrew](https://brew.sh/): `brew install git`
2. Install a current Python 3. The system Python on macOS can be missing or outdated, so use [Homebrew](https://brew.sh/):
   ```bash
   brew install python3
   ```
   or download an installer from [python.org/downloads/macos](https://www.python.org/downloads/macos/) (3.11+).
3. Open **Terminal** (Cmd + Space → "Terminal").
4. Check versions:
   ```bash
   git --version
   python3 --version
   ```
5. Clone this repository and go into it:
   ```bash
   git clone https://github.com/grubdeal/SiteTest.git
   cd SiteTest
   ```
6. Install the dependency:
   ```bash
   python3 -m pip install aiohttp colorama certifi
   ```
7. Run:
   ```bash
   python3 sitecheck.py
   ```

### 🐧 Linux

1. Git and Python 3 are usually already installed. Check:
   ```bash
   git --version
   python3 --version
   ```
   If either is missing, or Python is older than 3.9, install them:
   - Debian/Ubuntu: `sudo apt update && sudo apt install git python3 python3-pip`
   - Fedora: `sudo dnf install git python3 python3-pip`
   - Arch: `sudo pacman -S git python python-pip`
2. Clone this repository and go into it:
   ```bash
   git clone https://github.com/grubdeal/SiteTest.git
   cd SiteTest
   ```
3. Install the dependency:
   ```bash
   pip3 install aiohttp colorama certifi
   ```
4. Run:
   ```bash
   python3 sitecheck.py
   ```

---

## How to use it (interactive mode)

Just run `python sitecheck.py` (Windows) or `python3 sitecheck.py` (macOS/Linux) with no arguments — the program walks you through everything step by step:

```
Enter the URL of the site to test (e.g. example.com): mysite.com
...
Type exactly "I OWN mysite.com" to continue: I OWN mysite.com
How many requests should be sent [default 100]: 500
How many requests in parallel (concurrency) [default 10]: 20
Delay between requests in milliseconds [default 0]:
Timeout for a single request in seconds [default 10]:

[+] Sending 500 requests to https://mysite.com (concurrency=20)...

[  1/500] GET https://mysite.com -> 200 OK           (142 ms)
[  2/500] GET https://mysite.com -> 200 OK           (138 ms)
[  3/500] GET https://mysite.com -> 503 ERROR        (89 ms)
...
```

When the run finishes, the program prints a summary and offers to also run a WAF/firewall detection probe.

### What each question means

- **URL** — the site's address (you can omit `https://`, it's added automatically).
- **Authorization confirmation** — you must type exactly `I OWN <host>`; this guards against accidental or malicious use against a site you don't own.
- **How many requests should be sent** — the total number of requests for the whole run.
- **Concurrency** — how many requests are in flight at once. Higher = heavier load on the target.
- **Delay between requests (ms)** — a pause before each request (0 = no pause, maximum speed).
- **Timeout (seconds)** — how long to wait for a response before counting a request as failed.

---

## Non-interactive mode (for scripts/CI)

```bash
# Send exactly 500 requests, 20 at a time, no prompts (--yes-i-own-this)
python3 sitecheck.py count https://mysite.com --count 500 --concurrency 20 --yes-i-own-this

# WAF detection probe
python3 sitecheck.py waf https://mysite.com --yes-i-own-this

# Save results to JSON
python3 sitecheck.py count https://mysite.com --count 200 --yes-i-own-this --json results.json
```

Full option list:
```bash
python3 sitecheck.py count --help
python3 sitecheck.py waf --help
```

---

## Safety limits

- The tool only ever sends traffic **from the machine it runs on** — no distributed mode, no IP spoofing, no botnet.
- The non-interactive `count` mode has built-in ceilings: no more than 20000 requests and concurrency no higher than 300 without `--force`.
- Before sending any traffic, the tool always requires confirmation (unless you explicitly pass `--yes-i-own-this` for automation you control).

## Disclaimer

This tool is built for testing your own sites/infrastructure, or for testing with the explicit permission of the owner (e.g. under a pentest engagement). Each user is fully responsible for their own actions when using this tool, including complying with applicable law and obtaining any necessary authorization before running a test. Using this tool against systems you do not own and are not authorized to test is illegal in most jurisdictions and is solely the responsibility of whoever does it. The author does not control, and is not responsible for, how this tool is used by third parties after publication.

Use responsibly, and only against your own infrastructure.
