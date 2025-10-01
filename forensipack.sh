#!/bin/bash

###############################################################################
# forensipack.sh - DFIR Triage & Evidence Collection Toolkit
#
# Purpose: Interactive menu-driven forensic toolkit for triage, evidence 
#          acquisition, analysis helpers, and report generation.
#
# Usage:
#   Interactive: ./forensipack.sh
#   Non-interactive: ./forensipack.sh --non-interactive --target <host> --run <commands>
#   With config: ./forensipack.sh --config config.yml
#
# Dependencies (minimal):
#   Core: tcpdump, tshark, dd, xxd, sha256sum, md5sum, stat, find, file, 
#         strings, grep, sed, awk, sort, uniq, mount, losetup
#   Optional: avml/lime/winpmem, volatility/volatility3, sleuthkit, 
#             bulk_extractor, 7z/zip, jq, curl, openssl, whois, rsync, gpg
#
# Legal/Ethics Checklist:
#   - Only use on systems you own or have explicit authorization for
#   - Understand local laws and regulations
#   - Maintain chain of custody documentation
#   - Use in lab environment first for testing
#   - Production use may impact system stability
#
# Limitations:
#   - Memory analysis limited to basic Volatility plugins
#   - Windows memory acquisition requires external tools
#   - Advanced file carving requires separate tools
#   - Network analysis basic compared to specialized tools
#
# Configuration: See example config.yml format in header comments
###############################################################################

set -euo pipefail

# Script version
VERSION="1.0.0"

# Global variables
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_NAME="$(basename "$0")"
RUN_DIR=""
TARGET=""
NON_INTERACTIVE=false
FORCE=false
CONFIG_FILE=""
declare -A CONFIG

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Dependency lists
MINIMAL_DEPS=("tcpdump" "tshark" "dd" "xxd" "sha256sum" "md5sum" "stat" 
              "find" "file" "strings" "grep" "sed" "awk" "sort" "uniq" 
              "mount" "losetup")

OPTIONAL_DEPS=("avml" "lime" "winpmem" "volatility" "volatility3" "fls" 
               "tsk_recover" "mmls" "bulk_extractor" "7z" "zip" "jq" 
               "curl" "openssl" "whois" "rsync" "gpg" "hashdeep")

# Initialize configuration defaults
init_config() {
    CONFIG=(
        ["pcap_iface"]="eth0"
        ["pcap_duration"]="300"
        ["pcap_packets"]="10000"
        ["memory_tool"]="avml"
        ["gpg_recipient"]=""
        ["remote_server"]=""
        ["timeline_since"]=""
        ["timeline_until"]=""
        ["yara_rules_dir"]="./yara_rules"
        ["nsrl_db"]=""
    )
}

# Load configuration from file
load_config() {
    local config_file="$1"
    if [[ ! -f "$config_file" ]]; then
        log_error "Config file not found: $config_file"
        return 1
    fi
    
    while IFS=':' read -r key value; do
        # Remove leading/trailing whitespace
        key=$(echo "$key" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        value=$(echo "$value" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        
        if [[ -n "$key" && -n "$value" ]]; then
            CONFIG["$key"]="$value"
        fi
    done < <(grep -v '^#' "$config_file" | grep -v '^$')
}

# Logging functions
log() {
    local message="$1"
    local timestamp=$(date -u +"%Y-%m-%d %H:%M:%S UTC")
    echo -e "${GREEN}[$timestamp]${NC} $message" | tee -a "$RUN_DIR/run.log"
}

log_warn() {
    local message="$1"
    local timestamp=$(date -u +"%Y-%m-%d %H:%M:%S UTC")
    echo -e "${YELLOW}[$timestamp] WARN:${NC} $message" | tee -a "$RUN_DIR/run.log"
}

log_error() {
    local message="$1"
    local timestamp=$(date -u +"%Y-%m-%d %H:%M:%S UTC")
    echo -e "${RED}[$timestamp] ERROR:${NC} $message" | tee -a "$RUN_DIR/run.log"
}

# Chain of custody recording
record_coc() {
    local action="$1"
    local target="$2"
    local files_created="$3"
    local signature_required="${4:-false}"
    
    local timestamp=$(date -u +"%Y-%m-%d %H:%M:%S UTC")
    local user=$(whoami)
    local hostname=$(hostname)
    local cmd_line="$0 ${*:5}"
    
    {
        echo "=== Chain of Custody Entry ==="
        echo "Timestamp: $timestamp"
        echo "User: $user"
        echo "Hostname: $hostname"
        echo "Command: $cmd_line"
        echo "Action: $action"
        echo "Target: $target"
        echo "Files Created: $files_created"
        
        # Compute SHA256 for created files
        if [[ -n "$files_created" ]]; then
            echo "SHA256 Checksums:"
            IFS=',' read -ra files <<< "$files_created"
            for file in "${files[@]}"; do
                file=$(echo "$file" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
                if [[ -f "$file" ]]; then
                    sha256=$(sha256sum "$file" | cut -d' ' -f1)
                    echo "  $file: $sha256"
                fi
            done
        fi
        
        # Signature field
        if [[ "$signature_required" == "true" ]]; then
            echo "Signature: [PENDING]"
            echo "Note: Use 'gpg --sign $RUN_DIR/chain_of_custody.txt' to sign"
        else
            echo "Signature: [OPTIONAL]"
        fi
        echo "=============================="
        echo
    } >> "$RUN_DIR/chain_of_custody.txt"
    
    log "Chain of custody updated for: $action"
}

# Dependency checking
check_deps() {
    log "Checking dependencies..."
    
    local missing_minimal=()
    local missing_optional=()
    
    # Check minimal dependencies
    for dep in "${MINIMAL_DEPS[@]}"; do
        if ! command -v "$dep" &> /dev/null; then
            missing_minimal+=("$dep")
        fi
    done
    
    # Check optional dependencies
    for dep in "${OPTIONAL_DEPS[@]}"; do
        if ! command -v "$dep" &> /dev/null; then
            missing_optional+=("$dep")
        fi
    done
    
    # Report results
    if [[ ${#missing_minimal[@]} -gt 0 ]]; then
        log_error "Missing minimal dependencies: ${missing_minimal[*]}"
        echo "Installation hints:"
        for dep in "${missing_minimal[@]}"; do
            case $dep in
                tshark)
                    echo "  sudo apt install tshark || sudo yum install wireshark"
                    ;;
                dc3dd)
                    echo "  sudo apt install dc3dd || download from https://sourceforge.net/projects/dc3dd/"
                    ;;
                *)
                    echo "  sudo apt install $dep || sudo yum install $dep"
                    ;;
            esac
        done
        return 1
    fi
    
    if [[ ${#missing_optional[@]} -gt 0 ]]; then
        log_warn "Missing optional dependencies: ${missing_optional[*]}"
        echo "Some features will be limited. Installation hints:"
        for dep in "${missing_optional[@]}"; do
            case $dep in
                avml)
                    echo "  Download from: https://github.com/microsoft/avml"
                    ;;
                lime)
                    echo "  Compile from: https://github.com/504ensicsLabs/LiME"
                    ;;
                volatility3)
                    echo "  pip install volatility3"
                    ;;
                bulk_extractor)
                    echo "  sudo apt install bulk-extractor || compile from source"
                    ;;
                *)
                    echo "  $dep: Check package manager or project website"
                    ;;
            esac
        done
    else
        log "All dependencies satisfied"
    fi
    
    # Check root privileges for certain operations
    if [[ $EUID -ne 0 ]]; then
        log_warn "Running without root privileges. Some operations may fail."
    fi
    
    return 0
}

# Setup run directory
setup_run_dir() {
    local target="$1"
    local outdir="${2:-./results}"
    
    local timestamp=$(date -u +"%Y%m%d-%H%M%S")
    RUN_DIR="$outdir/${target}-${timestamp}"
    
    mkdir -p "$RUN_DIR"/{system,memory,disk,pcap,logs,recovered,archives,timeline,package}
    
    # Initialize chain of custody
    {
        echo "Forensic Toolkit Chain of Custody Log"
        echo "====================================="
        echo "Script: $SCRIPT_NAME"
        echo "Version: $VERSION"
        echo "Start Time: $(date -u +"%Y-%m-%d %H:%M:%S UTC")"
        echo "User: $(whoami)"
        echo "Hostname: $(hostname)"
        echo "Target: $target"
        echo "Command Line: $0 $*"
        echo "Run Directory: $RUN_DIR"
        echo "====================================="
        echo
    } > "$RUN_DIR/chain_of_custody.txt"
    
    # Initialize run log
    echo "Forensic Toolkit Run Log" > "$RUN_DIR/run.log"
    echo "========================" >> "$RUN_DIR/run.log"
    
    log "Run directory created: $RUN_DIR"
}

# Legal banner and confirmation
show_legal_banner() {
    cat << "EOF"

╔═════════════════════════════════════════════════════════════════════════╗
║                     FORENSIC TOOLKIT - LEGAL NOTICE                     ║
╠═════════════════════════════════════════════════════════════════════════╣
║ This tool is designed for authorized digital forensics and incident     ║
║ response activities only.                                               ║
║                                                                         ║
║ LEGAL REQUIREMENTS:                                                     ║
║ • Use only on systems you own or have explicit written authorization    ║
║ • Comply with all applicable laws and regulations                       ║
║ • Respect privacy and data protection requirements                      ║
║ • Maintain proper chain of custody documentation                        ║
║                                                                         ║
║ RISK WARNINGS:                                                          ║
║ • May impact system stability and performance                           ║
║ • Could trigger security monitoring alerts                              ║
║ • Potential data loss if used improperly                                ║
║ • Always test in lab environment first                                  ║
╚═════════════════════════════════════════════════════════════════════════╝

EOF

    if [[ "$NON_INTERACTIVE" == true && "$FORCE" == true ]]; then
        log "Non-interactive mode with force flag - skipping legal confirmation"
        return 0
    fi

    if [[ "$NON_INTERACTIVE" == false ]]; then
        echo -e "${YELLOW}Type 'I_HAVE_AUTH' to confirm you have proper authorization:${NC}"
        read -r confirmation
        if [[ "$confirmation" != "I_HAVE_AUTH" ]]; then
            log_error "Authorization confirmation failed. Exiting."
            exit 1
        fi
    fi
}

# Signal trapping for graceful shutdown
setup_signal_handlers() {
    trap 'graceful_shutdown' SIGINT SIGTERM
}

graceful_shutdown() {
    log "Received shutdown signal - stopping child processes..."
    
    # Stop any running tcpdump processes we started
    pkill -f "tcpdump.*$RUN_DIR" || true
    
    # Finalize chain of custody
    record_coc "SHUTDOWN" "Script termination" "" "false"
    
    log "Forensic toolkit shutdown complete"
    exit 0
}

# Triage & Collection functions
collect_system() {
    local target="${1:-localhost}"
    
    log "Starting system collection for: $target"
    record_coc "collect_system" "$target" "multiple system info files" "false"
    
    local system_dir="$RUN_DIR/system"
    
    # Basic system info
    log "Collecting basic system information..."
    uname -a > "$system_dir/uname.txt" 2>&1 || log_warn "uname failed"
    
    # Process information
    if command -v "ps" &> /dev/null; then
        ps aux > "$system_dir/ps_aux.txt" 2>&1 || log_warn "ps aux failed"
    fi
    
    # Network information
    if command -v "ss" &> /dev/null; then
        ss -tunap > "$system_dir/ss_tunap.txt" 2>&1 || log_warn "ss failed"
    elif command -v "netstat" &> /dev/null; then
        netstat -tunap > "$system_dir/netstat_tunap.txt" 2>&1 || log_warn "netstat failed"
    fi
    
    # Services
    if command -v "systemctl" &> /dev/null; then
        systemctl list-units --type=service > "$system_dir/services_systemctl.txt" 2>&1 || log_warn "systemctl services failed"
    fi
    
    # Cron jobs
    if command -v "crontab" &> /dev/null; then
        crontab -l > "$system_dir/crontab.txt" 2>&1 || log_warn "crontab failed"
    fi
    
    # Mount information
    mount > "$system_dir/mounts.txt" 2>&1 || log_warn "mount failed"
    
    # Kernel modules
    if [[ -f "/proc/modules" ]]; then
        cp /proc/modules "$system_dir/modules.txt"
    fi
    
    # Environment variables (selected)
    env | grep -E -i '(path|home|user|log|term|shell)' > "$system_dir/env_selected.txt" 2>&1
    
    # Open files
    if command -v "lsof" &> /dev/null; then
        lsof > "$system_dir/lsof.txt" 2>&1 || log_warn "lsof failed"
    fi
    
    # Firewall rules
    if command -v "iptables" &> /dev/null; then
        iptables -L -n -v > "$system_dir/iptables.txt" 2>&1 || log_warn "iptables failed"
    fi
    
    if command -v "ufw" &> /dev/null; then
        ufw status > "$system_dir/ufw_status.txt" 2>&1 || log_warn "ufw failed"
    fi
    
    log "System collection completed"
}

collect_logs() {
    local log_paths="${1:-/var/log}"
    
    log "Collecting logs from: $log_paths"
    
    local logs_dir="$RUN_DIR/logs"
    local files_created=""
    
    IFS=',' read -ra paths <<< "$log_paths"
    for path in "${paths[@]}"; do
        path=$(echo "$path" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        
        if [[ -d "$path" ]]; then
            log "Copying log directory: $path"
            if cp -r --preserve=timestamps "$path" "$logs_dir/" 2>/dev/null; then
                files_created="$files_created,$logs_dir/$(basename "$path")"
            else
                log_warn "Failed to copy log directory: $path"
            fi
        elif [[ -f "$path" ]]; then
            log "Copying log file: $path"
            if cp --preserve=timestamps "$path" "$logs_dir/" 2>/dev/null; then
                files_created="$files_created,$logs_dir/$(basename "$path")"
            else
                log_warn "Failed to copy log file: $path"
            fi
        else
            log_warn "Log path not found: $path"
        fi
    done
    
    # Compute SHA256 for all collected logs
    if [[ -n "$files_created" ]]; then
        find "$logs_dir" -type f -exec sha256sum {} \; > "$logs_dir/sha256sums.txt"
        files_created="$files_created,$logs_dir/sha256sums.txt"
    fi
    
    record_coc "collect_logs" "$log_paths" "$files_created" "false"
    log "Log collection completed"
}

snapshot_processes() {
    local pids="${1:-}"
    
    if [[ -z "$pids" ]]; then
        # Get all PIDs if none specified
        pids=$(ps -eo pid | tail -n +2 | tr '\n' ',' | sed 's/,$//')
    fi
    
    log "Snapshotting processes: $pids"
    
    local proc_dir="$RUN_DIR/system/process_snapshots"
    mkdir -p "$proc_dir"
    
    local files_created=""
    
    IFS=',' read -ra pid_array <<< "$pids"
    for pid in "${pid_array[@]}"; do
        pid=$(echo "$pid" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        
        if [[ ! -d "/proc/$pid" ]]; then
            log_warn "Process $pid not found"
            continue
        fi
        
        local pid_dir="$proc_dir/pid_$pid"
        mkdir -p "$pid_dir"
        
        # Process maps
        if [[ -f "/proc/$pid/maps" ]]; then
            cp "/proc/$pid/maps" "$pid_dir/maps.txt"
            files_created="$files_created,$pid_dir/maps.txt"
        fi
        
        # Process cmdline
        if [[ -f "/proc/$pid/cmdline" ]]; then
            cp "/proc/$pid/cmdline" "$pid_dir/cmdline.txt"
            files_created="$files_created,$pid_dir/cmdline.txt"
        fi
        
        # Process file descriptors
        if [[ -d "/proc/$pid/fd" ]]; then
            ls -la "/proc/$pid/fd" > "$pid_dir/fd_list.txt" 2>&1
            files_created="$files_created,$pid_dir/fd_list.txt"
        fi
        
        # Try gcore if available
        if command -v "gcore" &> /dev/null; then
            if [[ $EUID -eq 0 ]]; then
                log "Creating core dump for PID $pid"
                if gcore -o "$pid_dir/core" "$pid" > "$pid_dir/gcore.log" 2>&1; then
                    files_created="$files_created,$pid_dir/core.$pid"
                else
                    log_warn "gcore failed for PID $pid"
                fi
            else
                log_warn "Root required for gcore (PID $pid)"
            fi
        fi
    done
    
    record_coc "snapshot_processes" "$pids" "$files_created" "false"
    log "Process snapshot completed"
}

# Memory Acquisition & Analysis functions
acquire_memory() {
    local tool="${1:-${CONFIG[memory_tool]}}"
    
    log "Attempting memory acquisition with: $tool"
    
    local memory_dir="$RUN_DIR/memory"
    local memory_file="$memory_dir/memory.raw"
    local files_created=""
    
    case $tool in
        avml)
            if command -v "avml" &> /dev/null; then
                log "Using AVML for memory acquisition"
                if avml "$memory_file" > "$memory_dir/avml.log" 2>&1; then
                    files_created="$memory_file,$memory_dir/avml.log"
                else
                    log_error "AVML acquisition failed"
                    return 1
                fi
            else
                log_error "AVML not available"
                return 1
            fi
            ;;
        lime)
            if command -v "lime" &> /dev/null; then
                log "Using LiME for memory acquisition"
                local lime_module="/lib/modules/$(uname -r)/kernel/drivers/lime.ko"
                if [[ ! -f "$lime_module" ]]; then
                    log_error "LiME kernel module not found at $lime_module"
                    log "Compile LiME for your kernel: https://github.com/504ensicsLabs/LiME"
                    return 1
                fi
                if insmod "$lime_module" "path=$memory_file format=lime" 2>"$memory_dir/lime.log"; then
                    sleep 5
                    rmmod lime
                    files_created="$memory_file,$memory_dir/lime.log"
                else
                    log_error "LiME acquisition failed"
                    return 1
                fi
            else
                log_error "LiME not available"
                return 1
            fi
            ;;
        winpmem)
            log "Windows memory acquisition requires winpmem.exe"
            log "Download from: https://github.com/Velocidex/WinPmem"
            log "Usage: winpmem.exe -o $memory_file"
            return 1
            ;;
        *)
            log_error "Unknown memory tool: $tool"
            log "Available options: avml, lime, winpmem"
            return 1
            ;;
    esac
    
    # Compute SHA256
    if [[ -f "$memory_file" ]]; then
        sha256sum "$memory_file" > "$memory_file.sha256"
        files_created="$files_created,$memory_file.sha256"
        log "Memory acquisition completed: $(du -h "$memory_file" | cut -f1)"
    else
        log_error "Memory file not created"
        return 1
    fi
    
    record_coc "acquire_memory" "$tool" "$files_created" "true"
    log "Memory acquisition completed successfully"
}

mem_analyze() {
    local memory_file="${1:-$RUN_DIR/memory/memory.raw}"
    
    if [[ ! -f "$memory_file" ]]; then
        log_error "Memory file not found: $memory_file"
        return 1
    fi
    
    log "Starting memory analysis"
    
    local analysis_dir="$RUN_DIR/memory/memory-analysis"
    mkdir -p "$analysis_dir"
    local files_created=""
    
    # Try volatility3 first, then volatility2
    if command -v "volatility3" &> /dev/null; then
        log "Using volatility3 for memory analysis"
        
        local plugins=("windows.pslist.PsList" "windows.psscan.PsScan" 
                      "windows.netscan.NetScan" "windows.dlllist.DllList"
                      "windows.cmdline.CmdLine" "windows.malfind.Malfind")
        
        for plugin in "${plugins[@]}"; do
            local output_file="$analysis_dir/vol3_${plugin##*.}.txt"
            if volatility3 -f "$memory_file" "$plugin" > "$output_file" 2>> "$analysis_dir/vol3.log"; then
                files_created="$files_created,$output_file"
                log "Volatility3 $plugin completed"
            else
                log_warn "Volatility3 $plugin failed"
            fi
        done
        files_created="$files_created,$analysis_dir/vol3.log"
        
    elif command -v "volatility" &> /dev/null; then
        log "Using volatility for memory analysis"
        
        # First identify profile
        local profile=$(volatility -f "$memory_file" imageinfo 2>/dev/null | grep -o "Profile:.*" | cut -d' ' -f2 | head -1)
        if [[ -z "$profile" ]]; then
            log_warn "Could not determine volatility profile, using basic analysis"
            profile=""
        else
            log "Detected volatility profile: $profile"
        fi
        
        local plugins=("pslist" "psscan" "netscan" "dlllist" "cmdline" "malfind")
        
        for plugin in "${plugins[@]}"; do
            local output_file="$analysis_dir/vol_$plugin.txt"
            if [[ -n "$profile" ]]; then
                volatility -f "$memory_file" --profile="$profile" "$plugin" > "$output_file" 2>> "$analysis_dir/vol.log"
            else
                volatility -f "$memory_file" "$plugin" > "$output_file" 2>> "$analysis_dir/vol.log"
            fi
            
            if [[ $? -eq 0 ]]; then
                files_created="$files_created,$output_file"
                log "Volatility $plugin completed"
            else
                log_warn "Volatility $plugin failed"
            fi
        done
        files_created="$files_created,$analysis_dir/vol.log"
        
    else
        log_warn "Volatility not available, performing basic string analysis"
        
        # Basic string extraction
        strings "$memory_file" | head -10000 > "$analysis_dir/strings_top10000.txt"
        files_created="$files_created,$analysis_dir/strings_top10000.txt"
        
        # Search for IOCs
        strings "$memory_file" | grep -i -E "password|token|http://|https://|@|\.com" > "$analysis_dir/strings_suspicious.txt"
        files_created="$files_created,$analysis_dir/strings_suspicious.txt"
    fi
    
    record_coc "mem_analyze" "$memory_file" "$files_created" "false"
    log "Memory analysis completed"
}

mem_yara() {
    local memory_file="${1:-$RUN_DIR/memory/memory.raw}"
    local rules_dir="${2:-${CONFIG[yara_rules_dir]}}"
    
    if [[ ! -f "$memory_file" ]]; then
        log_error "Memory file not found: $memory_file"
        return 1
    fi
    
    if [[ ! -d "$rules_dir" ]]; then
        log_error "YARA rules directory not found: $rules_dir"
        return 1
    fi
    
    if ! command -v "yara" &> /dev/null; then
        log_error "YARA not installed"
        return 1
    fi
    
    log "Running YARA rules against memory image"
    
    local yara_dir="$RUN_DIR/memory/yara_scan"
    mkdir -p "$yara_dir"
    
    local files_created=""
    
    # Compile all YARA rules
    local compiled_rules="$yara_dir/compiled.yar"
    if find "$rules_dir" -name "*.yar" -o -name "*.yara" | xargs cat > "$yara_dir/all_rules.yar" 2>/dev/null; then
        if yara -r "$yara_dir/all_rules.yar" "$memory_file" > "$yara_dir/yara_results.txt" 2>"$yara_dir/yara.log"; then
            files_created="$files_created,$yara_dir/yara_results.txt"
            log "YARA scan completed"
        else
            log_warn "YARA scan produced errors"
        fi
        files_created="$files_created,$yara_dir/yara.log,$yara_dir/all_rules.yar"
    else
        log_error "Failed to compile YARA rules"
        return 1
    fi
    
    record_coc "mem_yara" "$memory_file with $rules_dir" "$files_created" "false"
    log "YARA memory analysis completed"
}

# Disk & File System Forensics functions
acquire_disk() {
    local source="${1:-}"
    
    if [[ -z "$source" ]]; then
        log_error "No disk source specified"
        return 1
    fi
    
    log "Starting disk acquisition from: $source"
    
    local disk_dir="$RUN_DIR/disk"
    local disk_image="$disk_dir/disk.img"
    local files_created=""
    
    # Check if source is device or file
    if [[ ! -e "$source" ]]; then
        log_error "Source not found: $source"
        return 1
    fi
    
    # Use dc3dd if available, else dd
    if command -v "dc3dd" &> /dev/null; then
        log "Using dc3dd for disk acquisition"
        if dc3dd if="$source" of="$disk_image" hash=sha256 log="$disk_dir/dc3dd.log" conv=noerror,sync; then
            files_created="$disk_image,$disk_dir/dc3dd.log"
        else
            log_error "dc3dd acquisition failed"
            return 1
        fi
    elif command -v "dd" &> /dev/null; then
        log "Using dd for disk acquisition"
        if dd if="$source" of="$disk_image" bs=4M conv=noerror,sync status=progress 2>"$disk_dir/dd.log"; then
            # Compute SHA256 separately
            sha256sum "$disk_image" > "$disk_image.sha256"
            files_created="$disk_image,$disk_dir/dd.log,$disk_image.sha256"
        else
            log_error "dd acquisition failed"
            return 1
        fi
    else
        log_error "No disk acquisition tool available"
        return 1
    fi
    
    record_coc "acquire_disk" "$source" "$files_created" "true"
    log "Disk acquisition completed: $(du -h "$disk_image" | cut -f1)"
}

mount_image() {
    local disk_image="${1:-$RUN_DIR/disk/disk.img}"
    
    if [[ ! -f "$disk_image" ]]; then
        log_error "Disk image not found: $disk_image"
        return 1
    fi
    
    if [[ $EUID -ne 0 ]]; then
        log_error "Root privileges required for mounting disk images"
        return 1
    fi
    
    log "Mounting disk image: $disk_image"
    
    local mount_dir="$RUN_DIR/disk/mounted"
    mkdir -p "$mount_dir"
    
    # Create loop device
    local loop_device=$(losetup -f --show "$disk_image")
    if [[ -z "$loop_device" ]]; then
        log_error "Failed to create loop device"
        return 1
    fi
    
    log "Created loop device: $loop_device"
    
    # Try to mount the filesystem
    local mounted=false
    local filesystems=("vfat" "ext4" "ext3" "ext2" "ntfs" "xfs")
    
    for fs in "${filesystems[@]}"; do
        if mount -t "$fs" -o ro,noatime "$loop_device" "$mount_dir" 2>/dev/null; then
            log "Successfully mounted as $fs"
            mounted=true
            break
        fi
    done
    
    if [[ "$mounted" == false ]]; then
        log_warn "Could not mount as standard filesystem, attempting partition scan"
        
        # Try to detect partitions
        if command -v "mmls" &> /dev/null; then
            mmls "$disk_image" > "$RUN_DIR/disk/partition_table.txt"
        fi
        
        # Cleanup loop device
        losetup -d "$loop_device"
        log_error "Failed to mount disk image"
        return 1
    fi
    
    echo "$loop_device" > "$RUN_DIR/disk/loop_device.txt"
    record_coc "mount_image" "$disk_image" "$mount_dir,$RUN_DIR/disk/loop_device.txt" "false"
    log "Disk image mounted at: $mount_dir"
}

fs_list() {
    local target="${1:-$RUN_DIR/disk/mounted}"
    
    if [[ ! -e "$target" ]]; then
        log_error "Target not found: $target"
        return 1
    fi
    
    log "Generating file system listing for: $target"
    
    local fs_dir="$RUN_DIR/disk/fs_analysis"
    mkdir -p "$fs_dir"
    local files_created=""
    
    # Basic file listing
    find "$target" -type f -exec ls -la {} \; > "$fs_dir/file_listing.txt" 2>/dev/null
    files_created="$files_created,$fs_dir/file_listing.txt"
    
    # Use sleuthkit tools if available
    if command -v "fls" &> /dev/null; then
        if [[ -f "$target" ]]; then
            # Target is a disk image
            fls -r "$target" > "$fs_dir/fls_recursive.txt" 2>"$fs_dir/fls.log"
            files_created="$files_created,$fs_dir/fls_recursive.txt,$fs_dir/fls.log"
        elif [[ -d "$target" ]]; then
            # Target is mounted directory
            fls -r "$target" > "$fs_dir/fls_recursive.txt" 2>"$fs_dir/fls.log"
            files_created="$files_created,$fs_dir/fls_recursive.txt,$fs_dir/fls.log"
        fi
    fi
    
    if command -v "mmls" &> /dev/null && [[ -f "$target" ]]; then
        mmls "$target" > "$fs_dir/partition_table.txt" 2>"$fs_dir/mmls.log"
        files_created="$files_created,$fs_dir/partition_table.txt,$fs_dir/mmls.log"
    fi
    
    record_coc "fs_list" "$target" "$files_created" "false"
    log "File system listing completed"
}

file_recover() {
    local source="${1:-$RUN_DIR/disk/disk.img}"
    local output_dir="${2:-$RUN_DIR/disk/recovered}"
    
    if [[ ! -e "$source" ]]; then
        log_error "Recovery source not found: $source"
        return 1
    fi
    
    log "Starting file recovery from: $source"
    
    mkdir -p "$output_dir"
    local files_created=""
    
    # Try tsk_recover first, then basic carving
    if command -v "tsk_recover" &> /dev/null; then
        log "Using tsk_recover for file recovery"
        if tsk_recover -e "$source" "$output_dir" > "$output_dir/tsk_recover.log" 2>&1; then
            files_created="$output_dir,$output_dir/tsk_recover.log"
            log "tsk_recover completed"
        else
            log_warn "tsk_recover failed, trying basic recovery"
        fi
    fi
    
    # Basic file carving using strings and file signatures
    if [[ $(find "$output_dir" -type f | wc -l) -eq 0 ]]; then
        log "Performing basic file carving"
        
        local carve_dir="$output_dir/carved"
        mkdir -p "$carve_dir"
        
        # Extract strings and look for file patterns
        strings -n 8 "$source" > "$carve_dir/all_strings.txt"
        
        # Simple JPEG carving (basic signature)
        if strings "$source" | grep -a -B5 -A100000 "^JFIF" > "$carve_dir/potential_jpegs.txt" 2>/dev/null; then
            log "Potential JPEGs carved"
        fi
        
        # Simple PDF carving
        if strings "$source" | grep -a -B5 -A100000 "^%PDF" > "$carve_dir/potential_pdfs.txt" 2>/dev/null; then
            log "Potential PDFs carved"
        fi
        
        files_created="$files_created,$carve_dir"
    fi
    
    # Generate recovery manifest
    find "$output_dir" -type f > "$output_dir/recovery_manifest.txt"
    files_created="$files_created,$output_dir/recovery_manifest.txt"
    
    record_coc "file_recover" "$source" "$files_created" "false"
    log "File recovery completed: $(find "$output_dir" -type f | wc -l) files recovered"
}

# Network Forensics functions
capture_pcap() {
    local interface="${1:-${CONFIG[pcap_iface]}}"
    local duration="${2:-${CONFIG[pcap_duration]}}"
    local packet_count="${3:-${CONFIG[pcap_packets]}}"
    
    log "Starting PCAP capture on interface: $interface"
    
    local pcap_dir="$RUN_DIR/pcap"
    local pcap_file="$pcap_dir/capture.pcap"
    local files_created=""
    
    # Check interface
    if ! ip link show "$interface" &> /dev/null; then
        log_error "Network interface not found: $interface"
        return 1
    fi
    
    if [[ $EUID -ne 0 ]]; then
        log_error "Root privileges required for packet capture"
        return 1
    fi
    
    # Start tcpdump
    log "Capturing $packet_count packets or $duration seconds on $interface"
    
    if timeout "$duration" tcpdump -i "$interface" -w "$pcap_file" -c "$packet_count" 2>"$pcap_dir/tcpdump.log"; then
        files_created="$pcap_file,$pcap_dir/tcpdump.log"
        
        # Compute SHA256
        sha256sum "$pcap_file" > "$pcap_file.sha256"
        files_created="$files_created,$pcap_file.sha256"
        
        log "PCAP capture completed: $(du -h "$pcap_file" | cut -f1)"
    else
        log_error "PCAP capture failed"
        return 1
    fi
    
    record_coc "capture_pcap" "$interface" "$files_created" "true"
    log "Network capture completed"
}

pcap_summary() {
    local pcap_file="${1:-$RUN_DIR/pcap/capture.pcap}"
    
    if [[ ! -f "$pcap_file" ]]; then
        log_error "PCAP file not found: $pcap_file"
        return 1
    fi
    
    log "Generating PCAP summary"
    
    local analysis_dir="$RUN_DIR/pcap/analysis"
    mkdir -p "$analysis_dir"
    local files_created=""
    
    if command -v "tshark" &> /dev/null; then
        # Conversation statistics
        tshark -r "$pcap_file" -q -z conv,ip > "$analysis_dir/ip_conversations.txt" 2>"$analysis_dir/tshark.log"
        files_created="$files_created,$analysis_dir/ip_conversations.txt"
        
        # Protocol hierarchy
        tshark -r "$pcap_file" -q -z io,phs > "$analysis_dir/protocol_hierarchy.txt" 2>>"$analysis_dir/tshark.log"
        files_created="$files_created,$analysis_dir/protocol_hierarchy.txt"
        
        # Top talkers
        tshark -r "$pcap_file" -q -z endpoints,ip > "$analysis_dir/ip_endpoints.txt" 2>>"$analysis_dir/tshark.log"
        files_created="$files_created,$analysis_dir/ip_endpoints.txt"
        
        # HTTP requests
        tshark -r "$pcap_file" -Y "http.request" -T fields -e http.host -e http.request.uri > "$analysis_dir/http_requests.txt" 2>>"$analysis_dir/tshark.log"
        files_created="$files_created,$analysis_dir/http_requests.txt"
        
        # DNS queries
        tshark -r "$pcap_file" -Y "dns.qry.name" -T fields -e dns.qry.name > "$analysis_dir/dns_queries.txt" 2>>"$analysis_dir/tshark.log"
        files_created="$files_created,$analysis_dir/dns_queries.txt"
        
        files_created="$files_created,$analysis_dir/tshark.log"
    else
        log_warn "tshark not available for detailed PCAP analysis"
        
        # Basic tcpdump summary
        tcpdump -r "$pcap_file" -n 2>/dev/null | head -1000 > "$analysis_dir/basic_summary.txt"
        files_created="$files_created,$analysis_dir/basic_summary.txt"
    fi
    
    record_coc "pcap_summary" "$pcap_file" "$files_created" "false"
    log "PCAP analysis completed"
}

extract_http() {
    local pcap_file="${1:-$RUN_DIR/pcap/capture.pcap}"
    
    if [[ ! -f "$pcap_file" ]]; then
        log_error "PCAP file not found: $pcap_file"
        return 1
    fi
    
    log "Extracting HTTP artifacts"
    
    local http_dir="$RUN_DIR/pcap/http_artifacts"
    mkdir -p "$http_dir"
    local files_created=""
    
    if command -v "tshark" &> /dev/null; then
        # Extract HTTP objects
        tshark -r "$pcap_file" --export-objects "http,$http_dir" 2>"$http_dir/tshark_export.log"
        
        # HTTP headers and URLs
        tshark -r "$pcap_file" -Y "http" -T fields -e frame.time -e ip.src -e ip.dst -e http.request.method -e http.request.uri -e http.host > "$http_dir/http_requests.csv" 2>>"$http_dir/tshark.log"
        
        # Response codes
        tshark -r "$pcap_file" -Y "http.response" -T fields -e frame.time -e ip.src -e ip.dst -e http.response.code > "$http_dir/http_responses.csv" 2>>"$http_dir/tshark.log"
        
        files_created="$http_dir,$http_dir/tshark_export.log,$http_dir/tshark.log,$http_dir/http_requests.csv,$http_dir/http_responses.csv"
        
        log "HTTP artifacts extracted: $(find "$http_dir" -type f | wc -l) files"
    else
        log_error "tshark required for HTTP extraction"
        return 1
    fi
    
    record_coc "extract_http" "$pcap_file" "$files_created" "false"
    log "HTTP extraction completed"
}

# Artifact Extraction & Hashing functions
hashcalc() {
    local target="${1:-/bin}"
    
    if [[ ! -e "$target" ]]; then
        log_error "Hashing target not found: $target"
        return 1
    fi
    
    log "Calculating hashes for: $target"
    
    local hashes_file="$RUN_DIR/hashes.csv"
    local files_created="$hashes_file"
    
    # Write CSV header
    echo "file_path,size_bytes,modification_time,md5_hash,sha1_hash,sha256_hash" > "$hashes_file"
    
    # Use hashdeep if available, else manual hashing
    if command -v "hashdeep" &> /dev/null; then
        hashdeep -r -l -c md5,sha1,sha256 "$target" > "$hashes_file.tmp" 2>"$RUN_DIR/hashdeep.log"
        # Convert hashdeep output to CSV
        awk '{print $2 "," $3 "," $4 "," $1}' "$hashes_file.tmp" >> "$hashes_file" 2>/dev/null
        rm "$hashes_file.tmp"
        files_created="$files_created,$RUN_DIR/hashdeep.log"
    else
        # Manual hashing with find
        find "$target" -type f -exec sha256sum {} \; > "$RUN_DIR/sha256sums.txt"
        find "$target" -type f -exec md5sum {} \; > "$RUN_DIR/md5sums.txt"
        find "$target" -type f -exec sha1sum {} \; > "$RUN_DIR/sha1sums.txt"
        
        # Merge into CSV (simplified)
        while IFS= read -r -d '' file; do
            if [[ -f "$file" ]]; then
                local size=$(stat -c%s "$file" 2>/dev/null || echo "0")
                local mtime=$(stat -c%y "$file" 2>/dev/null | cut -d'.' -f1 || echo "unknown")
                local md5=$(md5sum "$file" 2>/dev/null | cut -d' ' -f1 || echo "ERROR")
                local sha1=$(sha1sum "$file" 2>/dev/null | cut -d' ' -f1 || echo "ERROR")
                local sha256=$(sha256sum "$file" 2>/dev/null | cut -d' ' -f1 || echo "ERROR")
                
                echo "\"$file\",$size,$mtime,$md5,$sha1,$sha256" >> "$hashes_file"
            fi
        done < <(find "$target" -type f -print0)
        
        files_created="$files_created,$RUN_DIR/sha256sums.txt,$RUN_DIR/md5sums.txt,$RUN_DIR/sha1sums.txt"
    fi
    
    record_coc "hashcalc" "$target" "$files_created" "false"
    log "Hash calculation completed: $(wc -l < "$hashes_file") files hashed"
}

extract_strings() {
    local target="${1:-/bin/ls}"
    local output_dir="${2:-$RUN_DIR/strings}"
    
    if [[ ! -e "$target" ]]; then
        log_error "Strings target not found: $target"
        return 1
    fi
    
    log "Extracting strings from: $target"
    
    mkdir -p "$output_dir"
    local files_created=""
    
    if [[ -f "$target" ]]; then
        # Single file
        local base_name=$(basename "$target")
        strings "$target" > "$output_dir/${base_name}_strings.txt"
        files_created="$output_dir/${base_name}_strings.txt"
        
        # Search for IOCs
        strings "$target" | grep -i -E "password|token|key|http://|https://|@|\.com|\.org|\.net" > "$output_dir/${base_name}_suspicious.txt"
        files_created="$files_created,$output_dir/${base_name}_suspicious.txt"
        
    elif [[ -d "$target" ]]; then
        # Directory of files
        find "$target" -type f -exec strings {} \; > "$output_dir/all_strings.txt" 2>/dev/null
        files_created="$output_dir/all_strings.txt"
        
        find "$target" -type f -exec sh -c 'strings "$1" | grep -i -E "password|token|key|http://|https://|@|\.com|\.org|\.net" > "$2/$(basename "$1")_suspicious.txt"' _ {} "$output_dir" \;
        
        # Combine all suspicious strings
        find "$output_dir" -name "*_suspicious.txt" -exec cat {} \; > "$output_dir/combined_suspicious.txt"
        files_created="$files_created,$output_dir/combined_suspicious.txt"
    fi
    
    record_coc "extract_strings" "$target" "$files_created" "false"
    log "Strings extraction completed"
}

# Timeline Builder functions
build_timeline() {
    local target="${1:-/var/log}"
    local since="${2:-${CONFIG[timeline_since]}}"
    local until="${3:-${CONFIG[timeline_until]}}"
    
    if [[ ! -e "$target" ]]; then
        log_error "Timeline target not found: $target"
        return 1
    fi
    
    log "Building timeline for: $target"
    
    local timeline_dir="$RUN_DIR/timeline"
    local timeline_csv="$timeline_dir/timeline.csv"
    local timeline_html="$timeline_dir/timeline.html"
    mkdir -p "$timeline_dir"
    
    local files_created="$timeline_csv,$timeline_html"
    
    # Write CSV header
    echo "file_path,size_bytes,modification_time,access_time,change_time,sha256_hash" > "$timeline_csv"
    
    # Build find command with time filters
    local find_cmd="find \"$target\" -type f"
    
    if [[ -n "$since" ]]; then
        find_cmd="$find_cmd -newermt \"$since\""
    fi
    
    if [[ -n "$until" ]]; then
        find_cmd="$find_cmd ! -newermt \"$until\""
    fi
    
    # Collect file metadata
    log "Collecting file metadata..."
    eval "$find_cmd" -exec stat -c '%n,%s,%y,%x,%z' {} \; > "$timeline_dir/raw_timeline.txt" 2>/dev/null
    
    # Process each file and compute hashes
    while IFS= read -r line; do
        local file=$(echo "$line" | cut -d',' -f1)
        local size=$(echo "$line" | cut -d',' -f2)
        local mtime=$(echo "$line" | cut -d',' -f3)
        local atime=$(echo "$line" | cut -d',' -f4)
        local ctime=$(echo "$line" | cut -d',' -f5)
        
        local sha256=""
        if [[ -f "$file" ]]; then
            sha256=$(sha256sum "$file" 2>/dev/null | cut -d' ' -f1 || echo "ERROR")
        fi
        
        echo "\"$file\",$size,$mtime,$atime,$ctime,$sha256" >> "$timeline_csv"
    done < "$timeline_dir/raw_timeline.txt"
    
    # Generate HTML timeline
    generate_html_timeline "$timeline_csv" "$timeline_html"
    
    record_coc "build_timeline" "$target" "$files_created" "false"
    log "Timeline built: $(wc -l < "$timeline_csv") entries"
}

generate_html_timeline() {
    local csv_file="$1"
    local html_file="$2"
    
    cat > "$html_file" << EOF
<!DOCTYPE html>
<html>
<head>
    <title>Forensic Timeline</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        table { border-collapse: collapse; width: 100%; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background-color: #f2f2f2; }
        tr:nth-child(even) { background-color: #f9f9f9; }
        .timestamp { white-space: nowrap; }
    </style>
</head>
<body>
    <h1>Forensic Timeline</h1>
    <p>Generated: $(date -u +"%Y-%m-%d %H:%M:%S UTC")</p>
    <p>Total entries: $(wc -l < "$csv_file" | awk '{print $1-1}')</p>
    <table>
        <tr>
            <th>File Path</th>
            <th>Size</th>
            <th>Modification Time</th>
            <th>Access Time</th>
            <th>Change Time</th>
            <th>SHA256</th>
        </tr>
EOF

    # Skip header line and add table rows
    tail -n +2 "$csv_file" | while IFS= read -r line; do
        IFS=',' read -r path size mtime atime ctime sha256 <<< "$line"
        
        # Remove quotes from path
        path=$(echo "$path" | sed 's/^"//;s/"$//')
        
        cat >> "$html_file" << EOF
        <tr>
            <td><code>$path</code></td>
            <td>$size</td>
            <td class="timestamp">$mtime</td>
            <td class="timestamp">$atime</td>
            <td class="timestamp">$ctime</td>
            <td><code>${sha256:0:16}...</code></td>
        </tr>
EOF
    done

    cat >> "$html_file" << EOF
    </table>
</body>
</html>
EOF
}

# Chain-of-Custody & Packaging functions
package_evidence() {
    local encrypt="${1:-false}"
    local recipient="${2:-${CONFIG[gpg_recipient]}}"
    
    log "Packaging evidence from: $RUN_DIR"
    
    local package_dir="$RUN_DIR/package"
    local evidence_base="evidence_$(basename "$RUN_DIR")"
    local files_created=""
    
    # Create manifest
    local manifest="$package_dir/manifest.json"
    {
        echo "{"
        echo "  \"case_info\": {"
        echo "    \"script\": \"$SCRIPT_NAME\","
        echo "    \"version\": \"$VERSION\","
        echo "    \"target\": \"$TARGET\","
        echo "    \"created\": \"$(date -u -Iseconds)\","
        echo "    \"user\": \"$(whoami)\","
        echo "    \"hostname\": \"$(hostname)\""
        echo "  },"
        echo "  \"files\": ["
        
        local first=true
        find "$RUN_DIR" -type f | while read -r file; do
            if [[ "$first" == true ]]; then
                first=false
            else
                echo ","
            fi
            
            local rel_path="${file#$RUN_DIR/}"
            local size=$(stat -c%s "$file" 2>/dev/null || echo "0")
            local sha256=$(sha256sum "$file" 2>/dev/null | cut -d' ' -f1 || echo "ERROR")
            
            echo "    {"
            echo "      \"path\": \"$rel_path\","
            echo "      \"size\": $size,"
            echo "      \"sha256\": \"$sha256\""
            echo -n "    }"
        done
        echo
        echo "  ]"
        echo "}"
    } > "$manifest"
    
    files_created="$manifest"
    
    # Create archive
    log "Creating evidence archive..."
    
    local archive_path=""
    if command -v "7z" &> /dev/null; then
        archive_path="$package_dir/${evidence_base}.7z"
        if 7z a "$archive_path" "$RUN_DIR" > "$package_dir/7z.log" 2>&1; then
            files_created="$files_created,$archive_path"
            log "7z archive created: $archive_path"
        else
            log_error "7z archive creation failed"
            return 1
        fi
    elif command -v "zip" &> /dev/null; then
        archive_path="$package_dir/${evidence_base}.zip"
        if zip -r "$archive_path" "$RUN_DIR" > "$package_dir/zip.log" 2>&1; then
            files_created="$files_created,$archive_path"
            log "ZIP archive created: $archive_path"
        else
            log_error "ZIP archive creation failed"
            return 1
        fi
    else
        log_error "No archiving tool available (7z or zip required)"
        return 1
    fi
    
    # Encrypt if requested
    if [[ "$encrypt" == "true" && -n "$recipient" ]]; then
        if command -v "gpg" &> /dev/null; then
            log "Encrypting archive for recipient: $recipient"
            local encrypted_path="${archive_path}.gpg"
            if gpg --encrypt --recipient "$recipient" --output "$encrypted_path" "$archive_path" 2>"$package_dir/gpg.log"; then
                files_created="$files_created,$encrypted_path"
                # Remove unencrypted archive
                rm "$archive_path"
                log "Encrypted archive created: $encrypted_path"
            else
                log_error "GPG encryption failed"
                return 1
            fi
        else
            log_error "GPG not available for encryption"
            return 1
        fi
    fi
    
    record_coc "package_evidence" "$RUN_DIR" "$files_created" "true"
    log "Evidence packaging completed"
}

rsync_evidence() {
    local remote_server="${1:-${CONFIG[remote_server]}}"
    
    if [[ -z "$remote_server" ]]; then
        log_error "No remote server specified"
        return 1
    fi
    
    log "Synchronizing evidence to: $remote_server"
    
    if ! command -v "rsync" &> /dev/null; then
        log_error "rsync not available"
        return 1
    fi
    
    local package_dir="$RUN_DIR/package"
    local evidence_archive=$(find "$package_dir" -name "evidence_*" -type f | head -1)
    
    if [[ -z "$evidence_archive" ]]; then
        log_error "No evidence archive found - package evidence first"
        return 1
    fi
    
    if [[ "$NON_INTERACTIVE" == false ]]; then
        echo -e "${YELLOW}About to transfer evidence to: $remote_server${NC}"
        echo -e "${YELLOW}File: $(basename "$evidence_archive")${NC}"
        echo -e "${YELLOW}Type 'CONFIRM_TRANSFER' to proceed:${NC}"
        read -r confirmation
        if [[ "$confirmation" != "CONFIRM_TRANSFER" ]]; then
            log_error "Transfer confirmation failed"
            return 1
        fi
    fi
    
    log "Starting rsync transfer..."
    if rsync -av --progress "$evidence_archive" "$remote_server/" 2>"$package_dir/rsync.log"; then
        record_coc "rsync_evidence" "$remote_server" "$evidence_archive" "true"
        log "Evidence transfer completed"
    else
        log_error "Evidence transfer failed"
        return 1
    fi
}

# Interactive menu functions
show_main_menu() {
    while true; do
        clear
        echo -e "${BLUE}"
        echo "╔══════════════════════════════════════════════════╗"
        echo "║             Forensic Toolkit v$VERSION             ║"
        echo "╠══════════════════════════════════════════════════╣"
        echo "║ 1. Triage & Collection                          ║"
        echo "║ 2. Memory Acquisition & Analysis                ║"
        echo "║ 3. Disk & File System Forensics                 ║"
        echo "║ 4. Network Forensics                            ║"
        echo "║ 5. Artifact Extraction & Hashing                ║"
        echo "║ 6. Timeline Builder                             ║"
        echo "║ 7. Chain-of-Custody & Packaging                 ║"
        echo "║ 8. Dependencies & Health Check                  ║"
        echo "║ 9. Exit                                         ║"
        echo "╚══════════════════════════════════════════════════╝"
        echo -e "${NC}"
        
        read -p "Select option [1-9]: " choice
        
        case $choice in
            1) show_triage_menu ;;
            2) show_memory_menu ;;
            3) show_disk_menu ;;
            4) show_network_menu ;;
            5) show_artifact_menu ;;
            6) show_timeline_menu ;;
            7) show_packaging_menu ;;
            8) check_deps ;;
            9) 
                log "User exited forensic toolkit"
                exit 0 
                ;;
            *) 
                echo -e "${RED}Invalid option${NC}"
                sleep 1
                ;;
        esac
    done
}

show_triage_menu() {
    while true; do
        clear
        echo -e "${BLUE}"
        echo "╔══════════════════════════════════════════════════╗"
        echo "║               Triage & Collection               ║"
        echo "╠══════════════════════════════════════════════════╣"
        echo "║ 1. Collect System Information                   ║"
        echo "║ 2. Collect Log Files                           ║"
        echo "║ 3. Snapshot Processes                          ║"
        echo "║ 4. Back to Main Menu                           ║"
        echo "╚══════════════════════════════════════════════════╝"
        echo -e "${NC}"
        
        read -p "Select option [1-4]: " choice
        
        case $choice in
            1) 
                read -p "Enter target [localhost]: " target
                collect_system "${target:-localhost}"
                ;;
            2) 
                read -p "Enter log paths (comma-separated) [/var/log]: " log_paths
                collect_logs "${log_paths:-/var/log}"
                ;;
            3) 
                read -p "Enter PIDs to snapshot (comma-separated, empty for all): " pids
                snapshot_processes "$pids"
                ;;
            4) return ;;
            *) echo -e "${RED}Invalid option${NC}"; sleep 1 ;;
        esac
        
        echo
        read -p "Press Enter to continue..."
    done
}

show_memory_menu() {
    while true; do
        clear
        echo -e "${BLUE}"
        echo "╔══════════════════════════════════════════════════╗"
        echo "║            Memory Acquisition & Analysis        ║"
        echo "╠══════════════════════════════════════════════════╣"
        echo "║ 1. Acquire Memory Image                         ║"
        echo "║ 2. Analyze Memory                               ║"
        echo "║ 3. YARA Memory Scan                             ║"
        echo "║ 4. Back to Main Menu                            ║"
        echo "╚══════════════════════════════════════════════════╝"
        echo -e "${NC}"
        
        read -p "Select option [1-4]: " choice
        
        case $choice in
            1) 
                read -p "Enter memory tool [${CONFIG[memory_tool]}]: " tool
                acquire_memory "${tool:-${CONFIG[memory_tool]}}"
                ;;
            2) 
                read -p "Enter memory file path [$RUN_DIR/memory/memory.raw]: " mem_file
                mem_analyze "${mem_file:-$RUN_DIR/memory/memory.raw}"
                ;;
            3) 
                read -p "Enter memory file path [$RUN_DIR/memory/memory.raw]: " mem_file
                read -p "Enter YARA rules directory [${CONFIG[yara_rules_dir]}]: " rules_dir
                mem_yara "${mem_file:-$RUN_DIR/memory/memory.raw}" "${rules_dir:-${CONFIG[yara_rules_dir]}}"
                ;;
            4) return ;;
            *) echo -e "${RED}Invalid option${NC}"; sleep 1 ;;
        esac
        
        echo
        read -p "Press Enter to continue..."
    done
}

show_disk_menu() {
    while true; do
        clear
        echo -e "${BLUE}"
        echo "╔══════════════════════════════════════════════════╗"
        echo "║             Disk & File System Forensics        ║"
        echo "╠══════════════════════════════════════════════════╣"
        echo "║ 1. Acquire Disk Image                           ║"
        echo "║ 2. Mount Disk Image                             ║"
        echo "║ 3. File System Listing                          ║"
        echo "║ 4. File Recovery                                ║"
        echo "║ 5. Back to Main Menu                            ║"
        echo "╚══════════════════════════════════════════════════╝"
        echo -e "${NC}"
        
        read -p "Select option [1-5]: " choice
        
        case $choice in
            1) 
                read -p "Enter disk source (device or file): " source
                if [[ -n "$source" ]]; then
                    acquire_disk "$source"
                else
                    echo -e "${RED}Source required${NC}"
                fi
                ;;
            2) 
                read -p "Enter disk image path [$RUN_DIR/disk/disk.img]: " disk_image
                mount_image "${disk_image:-$RUN_DIR/disk/disk.img}"
                ;;
            3) 
                read -p "Enter target path [$RUN_DIR/disk/mounted]: " target
                fs_list "${target:-$RUN_DIR/disk/mounted}"
                ;;
            4) 
                read -p "Enter source path [$RUN_DIR/disk/disk.img]: " source
                read -p "Enter output directory [$RUN_DIR/disk/recovered]: " output_dir
                file_recover "${source:-$RUN_DIR/disk/disk.img}" "${output_dir:-$RUN_DIR/disk/recovered}"
                ;;
            5) return ;;
            *) echo -e "${RED}Invalid option${NC}"; sleep 1 ;;
        esac
        
        echo
        read -p "Press Enter to continue..."
    done
}

show_network_menu() {
    while true; do
        clear
        echo -e "${BLUE}"
        echo "╔══════════════════════════════════════════════════╗"
        echo "║                 Network Forensics               ║"
        echo "╠══════════════════════════════════════════════════╣"
        echo "║ 1. Capture Network Traffic                      ║"
        echo "║ 2. Analyze PCAP File                            ║"
        echo "║ 3. Extract HTTP Artifacts                       ║"
        echo "║ 4. Back to Main Menu                            ║"
        echo "╚══════════════════════════════════════════════════╝"
        echo -e "${NC}"
        
        read -p "Select option [1-4]: " choice
        
        case $choice in
            1) 
                read -p "Enter interface [${CONFIG[pcap_iface]}]: " interface
                read -p "Enter duration (seconds) [${CONFIG[pcap_duration]}]: " duration
                read -p "Enter packet count [${CONFIG[pcap_packets]}]: " packet_count
                capture_pcap "${interface:-${CONFIG[pcap_iface]}}" "${duration:-${CONFIG[pcap_duration]}}" "${packet_count:-${CONFIG[pcap_packets]}}"
                ;;
            2) 
                read -p "Enter PCAP file path [$RUN_DIR/pcap/capture.pcap]: " pcap_file
                pcap_summary "${pcap_file:-$RUN_DIR/pcap/capture.pcap}"
                ;;
            3) 
                read -p "Enter PCAP file path [$RUN_DIR/pcap/capture.pcap]: " pcap_file
                extract_http "${pcap_file:-$RUN_DIR/pcap/capture.pcap}"
                ;;
            4) return ;;
            *) echo -e "${RED}Invalid option${NC}"; sleep 1 ;;
        esac
        
        echo
        read -p "Press Enter to continue..."
    done
}

show_artifact_menu() {
    while true; do
        clear
        echo -e "${BLUE}"
        echo "╔══════════════════════════════════════════════════╗"
        echo "║           Artifact Extraction & Hashing         ║"
        echo "╠══════════════════════════════════════════════════╣"
        echo "║ 1. Calculate File Hashes                        ║"
        echo "║ 2. Extract Strings                              ║"
        echo "║ 3. Back to Main Menu                            ║"
        echo "╚══════════════════════════════════════════════════╝"
        echo -e "${NC}"
        
        read -p "Select option [1-3]: " choice
        
        case $choice in
            1) 
                read -p "Enter target path [/bin]: " target
                hashcalc "${target:-/bin}"
                ;;
            2) 
                read -p "Enter target path or file: " target
                if [[ -n "$target" ]]; then
                    extract_strings "$target"
                else
                    echo -e "${RED}Target required${NC}"
                fi
                ;;
            3) return ;;
            *) echo -e "${RED}Invalid option${NC}"; sleep 1 ;;
        esac
        
        echo
        read -p "Press Enter to continue..."
    done
}

show_timeline_menu() {
    while true; do
        clear
        echo -e "${BLUE}"
        echo "╔══════════════════════════════════════════════════╗"
        echo "║                  Timeline Builder               ║"
        echo "╠══════════════════════════════════════════════════╣"
        echo "║ 1. Build File Timeline                         ║"
        echo "║ 2. Back to Main Menu                           ║"
        echo "╚══════════════════════════════════════════════════╝"
        echo -e "${NC}"
        
        read -p "Select option [1-2]: " choice
        
        case $choice in
            1) 
                read -p "Enter target path [/var/log]: " target
                read -p "Enter start date (YYYY-MM-DD) [optional]: " since
                read -p "Enter end date (YYYY-MM-DD) [optional]: " until
                build_timeline "${target:-/var/log}" "$since" "$until"
                ;;
            2) return ;;
            *) echo -e "${RED}Invalid option${NC}"; sleep 1 ;;
        esac
        
        echo
        read -p "Press Enter to continue..."
    done
}

show_packaging_menu() {
    while true; do
        clear
        echo -e "${BLUE}"
        echo "╔══════════════════════════════════════════════════╗"
        echo "║           Chain-of-Custody & Packaging          ║"
        echo "╠══════════════════════════════════════════════════╣"
        echo "║ 1. Package Evidence                             ║"
        echo "║ 2. Transfer Evidence to Remote                 ║"
        echo "║ 3. Back to Main Menu                            ║"
        echo "╚══════════════════════════════════════════════════╝"
        echo -e "${NC}"
        
        read -p "Select option [1-3]: " choice
        
        case $choice in
            1) 
                read -p "Encrypt package? [y/N]: " encrypt
                if [[ "$encrypt" == [yY] ]]; then
                    read -p "GPG recipient email: " recipient
                    package_evidence "true" "$recipient"
                else
                    package_evidence "false"
                fi
                ;;
            2) 
                read -p "Enter remote server [${CONFIG[remote_server]}]: " remote
                rsync_evidence "${remote:-${CONFIG[remote_server]}}"
                ;;
            3) return ;;
            *) echo -e "${RED}Invalid option${NC}"; sleep 1 ;;
        esac
        
        echo
        read -p "Press Enter to continue..."
    done
}

# Non-interactive mode execution
run_non_interactive() {
    local commands="$1"
    
    log "Starting non-interactive execution: $commands"
    
    IFS=',' read -ra cmd_array <<< "$commands"
    for cmd in "${cmd_array[@]}"; do
        cmd=$(echo "$cmd" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        
        case $cmd in
            collect-system)
                collect_system "$TARGET"
                ;;
            collect-logs)
                collect_logs "/var/log"
                ;;
            snapshot-processes)
                snapshot_processes ""
                ;;
            acquire-memory)
                acquire_memory "${CONFIG[memory_tool]}"
                ;;
            mem-analyze)
                mem_analyze "$RUN_DIR/memory/memory.raw"
                ;;
            mem-yara)
                if [[ -d "${CONFIG[yara_rules_dir]}" ]]; then
                    mem_yara "$RUN_DIR/memory/memory.raw" "${CONFIG[yara_rules_dir]}"
                else
                    log_warn "YARA rules directory not found, skipping"
                fi
                ;;
            acquire-disk)
                if [[ -e "$TARGET" ]]; then
                    acquire_disk "$TARGET"
                else
                    log_error "Disk target not found: $TARGET"
                fi
                ;;
            mount-image)
                if [[ -f "$RUN_DIR/disk/disk.img" ]]; then
                    mount_image "$RUN_DIR/disk/disk.img"
                else
                    log_error "Disk image not found for mounting"
                fi
                ;;
            fs-list)
                if [[ -d "$RUN_DIR/disk/mounted" ]]; then
                    fs_list "$RUN_DIR/disk/mounted"
                else
                    fs_list "$TARGET"
                fi
                ;;
            file-recover)
                file_recover "$RUN_DIR/disk/disk.img"
                ;;
            capture-pcap)
                capture_pcap "${CONFIG[pcap_iface]}" "${CONFIG[pcap_duration]}" "${CONFIG[pcap_packets]}"
                ;;
            pcap-summary)
                pcap_summary "$RUN_DIR/pcap/capture.pcap"
                ;;
            extract-http)
                extract_http "$RUN_DIR/pcap/capture.pcap"
                ;;
            hashcalc)
                hashcalc "$TARGET"
                ;;
            extract-strings)
                extract_strings "$TARGET"
                ;;
            build-timeline)
                build_timeline "$TARGET"
                ;;
            package-evidence)
                package_evidence "false"
                ;;
            *)
                log_warn "Unknown command: $cmd"
                ;;
        esac
    done
    
    log "Non-interactive execution completed"
}

# Main script execution
main() {
    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            --non-interactive)
                NON_INTERACTIVE=true
                shift
                ;;
            --target)
                TARGET="$2"
                shift 2
                ;;
            --run)
                RUN_COMMANDS="$2"
                shift 2
                ;;
            --outdir)
                OUTDIR="$2"
                shift 2
                ;;
            --config)
                CONFIG_FILE="$2"
                shift 2
                ;;
            --force)
                FORCE=true
                shift
                ;;
            -h|--help)
                show_usage
                exit 0
                ;;
            -v|--version)
                echo "Forensic Toolkit v$VERSION"
                exit 0
                ;;
            *)
                echo "Unknown option: $1"
                show_usage
                exit 1
                ;;
        esac
    done
    
    # Initialize configuration
    init_config
    
    # Load config file if specified
    if [[ -n "$CONFIG_FILE" ]]; then
        load_config "$CONFIG_FILE"
    fi
    
    # Set default target if not provided
    if [[ -z "$TARGET" ]]; then
        TARGET="localhost"
    fi
    
    # Setup run directory
    setup_run_dir "$TARGET" "${OUTDIR:-./results}"
    
    # Setup signal handlers
    setup_signal_handlers
    
    # Show legal banner
    show_legal_banner
    
    # Check dependencies
    if ! check_deps; then
        log_error "Dependency check failed"
        exit 1
    fi
    
    # Execute in appropriate mode
    if [[ "$NON_INTERACTIVE" == true ]]; then
        if [[ -z "$RUN_COMMANDS" ]]; then
            log_error "No commands specified for non-interactive mode"
            show_usage
            exit 1
        fi
        run_non_interactive "$RUN_COMMANDS"
    else
        show_main_menu
    fi
}

show_usage() {
    cat << EOF
Usage: $0 [OPTIONS]

Forensic Toolkit - DFIR Triage & Evidence Collection

OPTIONS:
    --non-interactive          Run in non-interactive mode
    --target HOST_OR_PATH      Specify target host or disk path
    --run COMMANDS             Comma-separated list of commands to run
    --outdir PATH              Output directory for results
    --config FILE              Configuration file path
    --force                    Bypass confirmation prompts
    -h, --help                 Show this help message
    -v, --version              Show version information

EXAMPLE COMMANDS:
    Interactive mode:
        $0

    Non-interactive mode:
        $0 --non-interactive --target localhost --run collect-system,acquire-memory
        $0 --non-interactive --target /dev/sdb --run acquire-disk,fs-list

    With configuration:
        $0 --config myconfig.yml --non-interactive --target laptop --run collect-system,capture-pcap

AVAILABLE COMMANDS:
    collect-system, collect-logs, snapshot-processes,
    acquire-memory, mem-analyze, mem-yara,
    acquire-disk, mount-image, fs-list, file-recover,
    capture-pcap, pcap-summary, extract-http,
    hashcalc, extract-strings, build-timeline,
    package-evidence
EOF
}

# Start main execution
main "$@"
