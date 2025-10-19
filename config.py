"""
Configuration file for H4x0r Suite
Centralized configuration for timeouts, thread counts, and other parameters.
"""

import os

class Config:
    """Configuration class for H4x0r Suite."""

    # Network timeouts
    REQUEST_TIMEOUT = 10
    CRT_SH_TIMEOUT = 35
    NUCLEI_TIMEOUT = 300

    # Threading
    DEFAULT_THREADS = 10
    PORT_SCAN_THREADS = 50
    BUGBOUNTY_PROCESSES = 30

    # Output directories
    DEFAULT_OUTPUT_DIR = "scan_results"
    BUGBOUNTY_OUTPUT_DIR = "output"

    # File paths
    CVE_DB_PATH = "nvdcve-1.1-2025.json"
    NUCLEI_TEMPLATES_PATH = os.path.join(os.path.dirname(__file__), 'inc', 'nuclei-templates')

    # Common directories for enumeration
    COMMON_DIRS = [
        'admin', 'administrator', 'wp-admin', 'wp-content', 'wp-includes',
        'login', 'dashboard', 'panel', 'control', 'cpanel', 'phpmyadmin',
        'backup', 'backups', 'old', 'test', 'dev', 'staging', 'api',
        'uploads', 'files', 'images', 'css', 'js', 'assets', 'static',
        'config', 'conf', 'configuration', 'settings', 'setup',
        'robots.txt', '.git', '.svn', '.hg', 'sitemap.xml', 'crossdomain.xml'
    ]

    # Nuclei scan settings
    NUCLEI_COMMAND = [
        'nuclei',
        '-u', '{target}',
        '-t', 'http,ssl',
        '-o', '{output_file}',
        '-json',
        '-s', 'high,critical,medium',
        '-silent'
    ]

    # Rate limiting (requests per second)
    RATE_LIMIT = 10

    # Web crawling settings
    DEFAULT_CRAWL_MAX_PAGES = 100
    DEFAULT_CRAWL_MAX_DEPTH = 3
    DEFAULT_CRAWL_THREADS = 10
    DEFAULT_CRAWL_DELAY = 1.0

    # Chunk size for file downloads
    DOWNLOAD_CHUNK_SIZE = 128

    # Encoding for file operations
    FILE_ENCODING = 'utf-8'
    FILE_ERRORS = 'ignore'