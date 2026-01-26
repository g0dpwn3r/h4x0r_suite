# H4x0r Suite

## Professional Educational Cybersecurity Toolkit

H4x0r Suite is a comprehensive, educational penetration testing toolkit designed to help cybersecurity students and professionals learn about vulnerability assessment and ethical hacking techniques. This tool provides a safe, controlled environment for understanding common security vulnerabilities and defensive strategies.

## ⚠️ Legal Disclaimer

**IMPORTANT: This tool is strictly for educational and research purposes only.**

- **Do not use this tool on systems you do not own or have explicit permission to test.**
- **Unauthorized use of this tool may violate local, state, or federal laws.**
- **The author and contributors are not responsible for any misuse or damage caused by this tool.**
- **Always obtain written permission before performing security assessments.**
- **Use this tool responsibly and ethically to learn about cybersecurity, not to harm others.**

This toolkit is designed to promote cybersecurity education and awareness. Breaking the law is never acceptable, and we strongly encourage ethical use of technology.

## Installation

### Prerequisites
- Python 3.7 or higher
- pip package manager

### Dependencies
Install the required Python packages using pip:

```bash
pip install -r requirements.txt
```

### Key Dependencies
- `requests` - HTTP library for web interactions
- `beautifulsoup4` - HTML parsing for web scraping
- `python-nmap` - Network scanning capabilities
- `paramiko` - SSH connections
- `pycryptodome` - Encryption/decryption operations
- `selenium` - Web browser automation
- `rich` - Enhanced terminal output formatting

### Optional Dependencies
- `nuclei` - Advanced vulnerability scanning (must be installed separately)
- CVE database files for vulnerability correlation

## Usage Guide

The H4x0r Suite is a command-line application with multiple tools accessible as subcommands.

### Getting Help
To see the main help menu and a list of all available tools, run:
```bash
python main.py -h
```
To get help for a specific tool, use the `-h` flag after the tool's name. For example:
```bash
python main.py scan -h
```

### Available Tools

##### 1. Web Scraper
Extracts links from a given website.

**Usage:**
```bash
python main.py scrape https://example.com
```

##### 2. Basic Vulnerability Scanner
Performs a security assessment, including port scanning, technology detection, and basic vulnerability checks.

**Usage:**
```bash
python main.py scan https://example.com --full-port-scan
```

##### 3. Enhanced Vulnerability Scanner
Runs an advanced scan with directory enumeration and Nuclei integration for deeper analysis.

**Usage:**
```bash
python main.py escan https://example.com --threads 20
```

##### 4. WHOIS Lookup
Retrieves domain registration information for a target.

**Usage:**
```bash
python main.py lookup example.com
```

##### 5. Remote Shell Listener
Starts a listener to accept incoming reverse shell connections.

**Usage:**
```bash
python main.py shell --ip 0.0.0.0 --port 4444
```

##### 6. Subdomain Finder
Discovers subdomains for a given domain using Certificate Transparency logs.

**Usage:**
```bash
python main.py find --domain example.com
```

##### 7. File Encryption Tool
Encrypts a file and generates a Python-based loader to decrypt and execute it.

**Usage:**
```bash
python main.py hide my_script.py loader.py --extension py
```

##### 8. Bug Bounty Target Extractor
Downloads and processes ProjectDiscovery's Chaos dataset to extract a list of bug bounty targets.

**Usage:**
```bash
python main.py bounty --directory my_targets --output targets.txt
```

### Advanced Usage

##### Batch Scanning
Scan multiple targets from a file:

```bash
# Create a file with one URL per line
echo "https://example.com" > targets.txt
echo "https://test.com" >> targets.txt

# Run a batch scan
python main.py scan targets.txt
```

##### Wildcard Domain Scanning
Scan all subdomains of a domain:

```bash
python main.py scan "*.example.com"
```

## Features

### Vulnerability Scanners
- **XSS Detection**: Tests for Cross-Site Scripting vulnerabilities using multiple payloads
- **SQL Injection Testing**: Checks for SQL injection vulnerabilities with error-based and boolean-based detection
- **Directory Traversal**: Identifies path traversal vulnerabilities
- **CSRF Detection**: Checks for missing Cross-Site Request Forgery tokens
- **SSRF Testing**: Server-Side Request Forgery vulnerability assessment
- **Open Redirect**: Tests for URL redirection vulnerabilities
- **CORS Misconfiguration**: Checks for Cross-Origin Resource Sharing issues
- **Subdomain Takeover**: Identifies potential subdomain takeover vulnerabilities

### Network Tools
- **Port Scanner**: Comprehensive port scanning with support for all 65535 ports
- **Technology Detection**: Identifies web technologies, frameworks, and server software
- **WHOIS Lookup**: Domain registration information retrieval

### Web Scraping
- **Link Extraction**: Automated link harvesting from websites
- **Content Analysis**: HTML parsing and data extraction

### Advanced Features
- **CVE Correlation**: Matches detected technologies with known vulnerabilities
- **Directory Enumeration**: Discovers hidden directories and files
- **Nuclei Integration**: Advanced vulnerability scanning with Nuclei templates
- **File Encryption**: Secure file encryption with Blowfish algorithm
- **Remote Shell**: Network-based command execution capabilities

### Reporting
- **JSON Output**: Structured scan results in JSON format
- **Text Summaries**: Human-readable vulnerability reports
- **Comprehensive Logging**: Detailed scan progress and findings

## Architecture Overview

### Project Structure
```
h4x0r_suite/
├── main.py                 # Main application entry point
├── requirements.txt        # Python dependencies
├── inc/                    # Core modules directory
│   ├── scanner.py          # Basic vulnerability scanner
│   ├── enhanced_scanner.py # Advanced scanner with Nuclei
│   ├── finder.py           # Subdomain enumeration
│   ├── hidder.py           # File encryption tool
│   ├── shell.py            # Remote shell listener
│   ├── scraper.py          # Web scraping tool
│   ├── lookup.py           # WHOIS lookup tool
│   ├── bugbounty.py        # Chaos dataset extractor
│   ├── vulnerability_checks.py # Core vulnerability tests
│   ├── port_scanner.py     # Network port scanning
│   ├── cve_checker.py      # CVE database integration
│   ├── report_generator.py # Scan result reporting
│   └── utils.py            # Utility functions
├── util/                   # Utility scripts
├── bitch/                  # Additional tools (educational examples)
└── README.md              # This documentation
```

### Module Architecture
- **Main Controller**: `main.py` provides the interactive menu system
- **Core Scanners**: Modular vulnerability assessment components
- **Utility Modules**: Shared functionality for URL normalization, logging, etc.
- **Reporting System**: Structured output generation for scan results
- **External Integration**: Support for Nuclei, NVD CVE database, and other tools

### Design Principles
- **Modularity**: Each tool operates independently with clear interfaces
- **Extensibility**: Easy to add new vulnerability checks and scanning modules
- **Educational Focus**: Code is well-documented for learning purposes
- **Safety**: Built-in safeguards and ethical usage guidelines

## Contributing

We welcome contributions to improve H4x0r Suite! Please follow these guidelines:

### Getting Started
1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature-name`
3. Make your changes
4. Test thoroughly
5. Submit a pull request

### Contribution Guidelines
- **Code Quality**: Follow PEP 8 style guidelines
- **Documentation**: Add docstrings and comments for new code
- **Testing**: Test your changes thoroughly before submitting
- **Ethical Use**: Ensure contributions align with educational and ethical purposes
- **Security**: Do not introduce actual malware or harmful code

### Areas for Contribution
- New vulnerability detection modules
- Improved reporting and visualization
- Performance optimizations
- Additional integration with security tools
- Enhanced documentation and examples

### Code of Conduct
- Respect ethical boundaries and legal requirements
- Be constructive and professional in discussions
- Help maintain the educational focus of the project
- Report security issues responsibly

## License

This project is licensed under the MIT License - see the LICENSE file for details.

**License Permissions:**
- ✅ Commercial use
- ✅ Modification
- ✅ Distribution
- ✅ Private use

**License Limitations:**
- ❌ No liability
- ❌ No warranty

## Contact & Support

### Educational Resources
- **Documentation**: This README and inline code documentation
- **Community**: GitHub Issues for questions and discussions
- **Learning**: Use this tool alongside official cybersecurity training

### Security Issues
If you discover security vulnerabilities in H4x0r Suite itself (not targets being scanned):
- **Do not create public issues**
- Email security concerns to: [security contact email would go here]
- Allow time for fixes before public disclosure

### Support
- **Bug Reports**: Use GitHub Issues with detailed reproduction steps
- **Feature Requests**: GitHub Issues with "enhancement" label
- **Questions**: Check existing issues before creating new ones

### Disclaimer
This tool is provided "as is" without warranty of any kind. The authors and contributors are not responsible for any damages or legal issues arising from its use. Always use responsibly and within legal boundaries.

---

**Remember: Knowledge is power, but with great power comes great responsibility. Use this tool to learn, protect, and defend - never to harm.**