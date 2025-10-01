# ForensiPack - DFIR Triage & Evidence Collection Toolkit

ForensiPack is a comprehensive, interactive menu-driven forensic toolkit designed for digital forensics and incident response (DFIR) professionals. It streamlines the process of triage, evidence collection, and analysis in both live and post-mortem scenarios.

## Features

- **Interactive Menu System**: Easy-to-navigate interface for all forensic operations
- **Multiple Operation Modes**: Supports interactive, non-interactive, and configuration-based execution
- **Comprehensive Evidence Collection**:
  - Memory acquisition and analysis
  - Disk imaging and analysis
  - Network traffic capture and analysis
  - File system timeline creation
  - Log file collection and analysis
  - Registry analysis (Windows)
  - Browser artifact collection
  - YARA rule scanning
  - Hashing and integrity verification
- **Report Generation**: Comprehensive HTML reports with findings
- **Chain of Custody**: Built-in documentation for forensic soundness
- **Modular Design**: Easy to extend with new functionality

## Prerequisites

### Core Dependencies (Required)
- `tcpdump`
- `tshark`
- `dd`
- `xxd`
- `sha256sum`
- `md5sum`
- `stat`
- `find`
- `file`
- `strings`
- `grep`
- `sed`
- `awk`
- `sort`
- `uniq`
- `mount`
- `losetup`

### Optional Dependencies
- Memory Analysis: `avml`, `lime`, `winpmem`, `volatility`, `volatility3`
- File System Analysis: `sleuthkit` (fls, tsk_recover, mmls)
- Data Extraction: `bulk_extractor`
- Compression: `7z`, `zip`
- Utilities: `jq`, `curl`, `openssl`, `whois`, `rsync`, `gpg`, `hashdeep`

## Installation

1. Clone the repository:
   ```bash
   git clone <repository-url>
   cd forensipack
   ```

2. Make the script executable:
   ```bash
   chmod +x forensipack.sh
   ```

3. Install dependencies (Debian/Ubuntu example):
   ```bash
   sudo apt-get update
   sudo apt-get install tcpdump tshark ddrescue xxd coreutils file 
   sudo apt-get install sleuthkit bulk-extractor jq curl openssl whois rsync gnupg hashdeep
   ```

## Usage

### Interactive Mode (Default)
```bash
sudo ./forensipack.sh
```

### Non-Interactive Mode
```bash
sudo ./forensipack.sh --non-interactive --target <host> --run "<command1> <command2>"
```

### Configuration File Mode
```bash
sudo ./forensipack.sh --config config.yml
```

### Command Line Options
```
--non-interactive   Run in non-interactive mode
--target <host>     Specify target host (required for non-interactive mode)
--run <commands>    Commands to run (comma-separated)
--config <file>     Load configuration from YAML file
--force             Skip confirmation prompts
--version           Show version information
--help              Show help message
```

## Configuration

Create a `config.yml` file to customize ForensiPack's behavior. Example:

```yaml
# Network interface for packet capture
pcap_iface: eth0

# Capture duration in seconds (0 for unlimited)
pcap_duration: 300

# Maximum packets to capture (0 for unlimited)
pcap_packets: 10000

# Memory acquisition tool (avml, lime, winpmem, or dd)
memory_tool: avml

# GPG recipient for encryption
gpg_recipient: your-email@example.com

# Remote server for evidence transfer
remote_server: user@backup-server:/path/to/backup

# Timeline date range (YYYY-MM-DD)
timeline_since: "2023-01-01"
timeline_until: "2023-12-31"

# YARA rules directory
yara_rules_dir: "/path/to/yara/rules"

# NSRL database path (for hash filtering)
nsrl_db: "/path/to/nsrl.db"
```

## Example Workflows

### Basic Triage Collection
```bash
sudo ./forensipack.sh
# Select: 1. System Information
# Select: 2. Memory Acquisition
# Select: 3. Network Capture
# Select: 4. File System Timeline
# Select: 9. Generate Report
```

### Automated Collection with Config
```bash
# Create config file
echo 'memory_tool: avml
pcap_duration: 600
gpg_recipient: investigator@example.com' > config.yml

# Run collection
sudo ./forensipack.sh --config config.yml
```

## Output Structure

All collected evidence is organized in the following directory structure:
```
forensipack_YYYYMMDD_HHMMSS/
├── memory/
│   ├── memory.raw           # Raw memory dump
│   └── volatility/          # Volatility analysis output
├── disk/
│   └── disk_image.dd        # Disk image
├── network/
│   ├── capture.pcap         # Network traffic capture
│   └── netstat.txt          # Network connections
├── filesystem/
│   ├── timeline.csv         # File system timeline
│   └── hashes/              # File hashes
├── logs/
│   ├── system_info/         # System information
│   └── process_list.txt     # Running processes
├── registry/                # Windows registry hives
├── browser/                 # Browser artifacts
├── yara/                    # YARA scan results
└── report.html              # HTML report
```

## Legal and Ethical Considerations

- Only use this tool on systems you own or have explicit authorization to test
- Understand and comply with all applicable laws and regulations
- Maintain proper chain of custody documentation
- Test in a lab environment before production use
- Be aware that some operations may impact system stability

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Author

- **Security Researcher**

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/NewFeature`)
3. Commit your changes (`git commit -am 'Add some feature'`)
4. Push to the branch (`git push origin feature/NewFeature`)
5. Open a Pull Request

## Acknowledgments

- Inspired by various open-source forensic tools and methodologies
- Thanks to the DFIR community for their contributions and support
