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

### Running the Main Application
Start the interactive menu system:

```bash
python main.py
```

### Available Tools

#### 1. Web Scraper
Extract links and information from websites.

**Usage:**
```bash
# From main menu: Select option 1
Enter the URL to scrape: https://example.com
```

#### 2. Basic Vulnerability Scanner
Perform comprehensive security assessments including:
- Port scanning
- Technology detection
- Vulnerability checks (XSS, SQLi, Directory Traversal)
- CVE correlation

**Usage:**
```bash
# From main menu: Select option 2
Enter arguments for the scanner: https://example.com --full-port-scan --output results/
```

**Command-line usage:**
```bash
python -m inc.scanner https://example.com --full-port-scan
```

#### 3. Enhanced Vulnerability Scanner
Advanced scanning with directory enumeration and Nuclei integration.

**Usage:**
```bash
# From main menu: Select option 3
Enter arguments for the scanner: https://example.com --threads 20 --nuclei-only
```

**Command-line usage:**
```bash
python -m inc.enhanced_scanner https://example.com --dirs-only
```

#### 4. WHOIS Lookup
Retrieve domain registration information.

**Usage:**
```bash
# From main menu: Select option 4
Enter arguments for the scanner: -t example.com
```

#### 5. Remote Shell Listener
Set up a listening server for remote shell connections.

**Usage:**
```bash
# From main menu: Select option 5
Arguments are -ip target_address -p target_port
Enter arguments for the shell: -ip 0.0.0.0 -p 4444
```

#### 6. Subdomain Finder
Discover subdomains using Certificate Transparency logs.

**Usage:**
```bash
# From main menu: Select option 6
The arguments are -d --domain <domainname>
Enter arguments for the scanner: -d example.com
```

#### 7. File Encryption Tool
Encrypt files with Blowfish encryption and generate Python loaders.

**Usage:**
```bash
# From main menu: Select option 7
file_path <file_path> output_loader <output_file> -e --extension <extension> --key <key>
Enter arguments for the scraper: myfile.py output_loader.py -e py
```

### Batch Scanning
Scan multiple targets from a file:

```bash
# Create a file with one URL per line
echo "https://example.com" > targets.txt
echo "https://test.com" >> targets.txt

# Run batch scan
python -m inc.scanner targets.txt
```

### Wildcard Domain Scanning
Scan all subdomains of a domain:

```bash
python -m inc.scanner "*.example.com"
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