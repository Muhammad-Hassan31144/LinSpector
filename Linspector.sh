#!/bin/bash
#=============================================================================
#  _      _                           _             
# | |    (_)                         | |            
# | |     _ _ __  ___ _ __   ___  ___| |_ ___  _ __ 
# | |    | | '_ \/ __| '_ \ / _ \/ __| __/ _ \| '__|
# | |____| | | | \__ \ |_) |  __/ (__| || (_) | |   
# |______|_|_| |_|___/ .__/ \___|\___|\__\___/|_|   
#                    | |                            
#                    |_|                            
#
# Inspecting the Linux so you don't have to.
#=============================================================================
# Linux host reporting and software inventory
# Based on original LinEnum by rebootuser
#=============================================================================
version="1.7.1-dev"
script_name="Linspector"

QUIET_MODE=0
report=""
keyword=""
thorough=0

#=============================================================================
# VERSION INSPECTION SETTINGS
#=============================================================================
# Enable version inspection mode (-i flag)
INSPECT_VERSIONS=0
# Array to store discovered versions for final report
declare -A VERSION_INVENTORY=()

#=============================================================================
# RESOURCE OPTIMIZATION SETTINGS (Adjust these based on your server capacity)
#=============================================================================
# Delay between major scan sections (seconds) - prevents CPU spikes
SECTION_DELAY=0.3
# Delay between heavy find operations (seconds)
FIND_DELAY=0.1
# Max depth for expensive recursive searches
MAX_FIND_DEPTH=6
# Enable low-priority execution (nice/ionice) - 1=enabled, 0=disabled
LOW_PRIORITY=1
# Max results for find operations to prevent memory bloat
MAX_FIND_RESULTS=500

# Passive observations for the report. No host queries run when sourced.
declare -a CACHED_SUID_FILES=()
declare -A CACHED_CAPABILITIES=()
CACHED_WRITABLE_CRONS=""
declare -a CACHED_WRITABLE_CRITICAL=()
IN_DOCKER_GROUP=0
IN_LXD_GROUP=0
IN_DOCKER_CONTAINER=0
CACHED_PATH="$PATH"

# Check if file/directory is readable
can_read() {
    [ -r "$1" ] 2>/dev/null
}

# VERSION EXTRACTION FUNCTIONS
#=============================================================================

# Store version in inventory for later reporting
store_version() {
    local component="$1"
    # A command can include several version strings in one banner.
    local version=${2%%$'\n'*}
    local source="$3"
    if [ -n "$version" ] && [ "$INSPECT_VERSIONS" = "1" ]; then
        VERSION_INVENTORY["$component"]="$version|$source"
    fi
}

# Get kernel version
get_kernel_version() {
    local ver
    ver=$(uname -r 2>/dev/null)
    store_version "Linux Kernel" "$ver" "uname -r"
    echo "$ver"
}

# Get sudo version
get_sudo_version() {
    local ver=""
    if command -v sudo >/dev/null 2>&1; then
        ver=$(sudo -V 2>/dev/null | grep "Sudo version" | awk '{print $3}')
        [ -n "$ver" ] && store_version "Sudo" "$ver" "sudo -V"
    fi
    echo "$ver"
}

# Get OpenSSH version
get_ssh_version() {
    local ver
    ver=$(ssh -V 2>&1 | grep -oE 'OpenSSH_[0-9]+\.[0-9]+(p[0-9]+)?' | sed 's/OpenSSH_//')
    store_version "OpenSSH Client" "$ver" "ssh -V"
    # Also check sshd (may require root)
    if command -v sshd >/dev/null 2>&1; then
        local sshd_ver
        sshd_ver=$(sshd -V 2>&1 | grep -oE 'OpenSSH_[0-9]+\.[0-9]+(p[0-9]+)?' | sed 's/OpenSSH_//' | head -1)
        [ -n "$sshd_ver" ] && store_version "OpenSSH Server" "$sshd_ver" "sshd -V"
    fi
    echo "$ver"
}

# Get Apache version
get_apache_version() {
    local ver=""
    if command -v apache2 >/dev/null 2>&1; then
        ver=$(apache2 -v 2>/dev/null | grep "Server version" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    fi
    if [ -z "$ver" ] && command -v httpd >/dev/null 2>&1; then
        ver=$(httpd -v 2>/dev/null | grep "Server version" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    fi
    [ -n "$ver" ] && store_version "Apache" "$ver" "apache2/httpd -v"
    echo "$ver"
}

# Get Nginx version
get_nginx_version() {
    local ver=""
    if command -v nginx >/dev/null 2>&1; then
        ver=$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
        [ -n "$ver" ] && store_version "Nginx" "$ver" "nginx -v"
    fi
    echo "$ver"
}

# Get MySQL/MariaDB version
get_mysql_version() {
    local ver
    ver=$(mysql --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    [ -n "$ver" ] && store_version "MySQL/MariaDB" "$ver" "mysql --version"
    echo "$ver"
}

# Get PostgreSQL version
get_postgres_version() {
    local ver
    ver=$(psql --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
    [ -n "$ver" ] && store_version "PostgreSQL" "$ver" "psql --version"
    echo "$ver"
}

# Get PHP version
get_php_version() {
    local ver
    ver=$(php -v 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    [ -n "$ver" ] && store_version "PHP" "$ver" "php -v"
    echo "$ver"
}

# Get Python versions
get_python_version() {
    local ver
    ver=$(python3 --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    [ -n "$ver" ] && store_version "Python3" "$ver" "python3 --version"
    ver=$(python --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    [ -n "$ver" ] && store_version "Python" "$ver" "python --version"
    echo "$ver"
}

# Get Node.js version
get_node_version() {
    local ver
    ver=$(node --version 2>/dev/null | tr -d 'v')
    [ -n "$ver" ] && store_version "Node.js" "$ver" "node --version"
    echo "$ver"
}

# Get Docker version
get_docker_version() {
    local ver
    ver=$(docker --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    [ -n "$ver" ] && store_version "Docker" "$ver" "docker --version"
    echo "$ver"
}

# Get OpenSSL version
get_openssl_version() {
    local ver
    ver=$(openssl version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+[a-z]?')
    [ -n "$ver" ] && store_version "OpenSSL" "$ver" "openssl version"
    echo "$ver"
}

# Get GCC version
get_gcc_version() {
    local ver
    ver=$(gcc --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    [ -n "$ver" ] && store_version "GCC" "$ver" "gcc --version"
    echo "$ver"
}

# Get Bash version
get_bash_version() {
    local ver
    ver=$(bash --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    [ -n "$ver" ] && store_version "Bash" "$ver" "bash --version"
    echo "$ver"
}

# Get cURL version
get_curl_version() {
    local ver
    ver=$(curl --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    [ -n "$ver" ] && store_version "cURL" "$ver" "curl --version"
    echo "$ver"
}

# Get wget version
get_wget_version() {
    local ver
    ver=$(wget --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?')
    [ -n "$ver" ] && store_version "Wget" "$ver" "wget --version"
    echo "$ver"
}

# Get Git version
get_git_version() {
    local ver
    ver=$(git --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    [ -n "$ver" ] && store_version "Git" "$ver" "git --version"
    echo "$ver"
}

# Get Perl version
get_perl_version() {
    local ver
    ver=$(perl -v 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | tr -d 'v')
    [ -n "$ver" ] && store_version "Perl" "$ver" "perl -v"
    echo "$ver"
}

# Get Ruby version
get_ruby_version() {
    local ver
    ver=$(ruby --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    [ -n "$ver" ] && store_version "Ruby" "$ver" "ruby --version"
    echo "$ver"
}

# Get systemd version
get_systemd_version() {
    local ver
    ver=$(systemctl --version 2>/dev/null | awk 'NR == 1 && $1 == "systemd" {print $2}')
    [ -n "$ver" ] && store_version "systemd" "$ver" "systemctl --version"
    echo "$ver"
}

# Get glibc version
get_glibc_version() {
    local ver
    ver=$(ldd --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+')
    [ -n "$ver" ] && store_version "glibc" "$ver" "ldd --version"
    echo "$ver"
}

# Collect all versions
collect_all_versions() {
    get_kernel_version >/dev/null
    get_sudo_version >/dev/null
    get_ssh_version >/dev/null
    get_bash_version >/dev/null
    get_openssl_version >/dev/null
    get_glibc_version >/dev/null
    get_systemd_version >/dev/null
    get_apache_version >/dev/null
    get_nginx_version >/dev/null
    get_mysql_version >/dev/null
    get_postgres_version >/dev/null
    get_php_version >/dev/null
    get_python_version >/dev/null
    get_node_version >/dev/null
    get_docker_version >/dev/null
    get_gcc_version >/dev/null
    get_curl_version >/dev/null
    get_wget_version >/dev/null
    get_git_version >/dev/null
    get_perl_version >/dev/null
    get_ruby_version >/dev/null
}

#=============================================================================
# OPTIMIZATION FUNCTIONS
#=============================================================================

# Run command with lower priority to reduce system impact
run_nice() {
    if [ "$LOW_PRIORITY" = "1" ] && command -v nice >/dev/null 2>&1; then
        if command -v ionice >/dev/null 2>&1; then
            nice -n 19 ionice -c 3 "$@" 2>/dev/null
        else
            nice -n 19 "$@" 2>/dev/null
        fi
    else
        "$@" 2>/dev/null
    fi
}

# Throttled find - limits results and uses lower priority
safe_find() {
    run_nice find "$@" 2>/dev/null | head -n "$MAX_FIND_RESULTS"
    sleep "$FIND_DELAY"
}

# Stream and print - avoids storing large outputs in memory
print_if_exists() {
    local label="$1"
    local content="$2"
    if [ -n "$content" ]; then
        echo -e "$label"
        echo "$content"
        echo ""
    fi
}

# Execute and stream - runs command and prints if output exists
exec_print() {
    local label="$1"
    shift
    local result
    result=$("$@" 2>/dev/null)
    print_if_exists "$label" "$result"
    unset result
}

# Add delay between sections
pause() {
    sleep "$SECTION_DELAY"
}

#=============================================================================
# HELP FUNCTION
#=============================================================================
banner() {
    echo ""
    echo -e "\e[00;36m  _      _                           _             \e[00m"
    echo -e "\e[00;36m | |    (_)                         | |            \e[00m"
    echo -e "\e[00;36m | |     _ _ __  ___ _ __   ___  ___| |_ ___  _ __ \e[00m"
    echo -e "\e[00;36m | |    | | '_ \/ __| '_ \ / _ \/ __| __/ _ \| '__|\e[00m"
    echo -e "\e[00;36m | |____| | | | \__ \ |_) |  __/ (__| || (_) | |   \e[00m"
    echo -e "\e[00;36m |______|_|_| |_|___/ .__/ \___|\___|\__\___/|_|   \e[00m"
    echo -e "\e[00;36m                    | |                            \e[00m"
    echo -e "\e[00;36m                    |_|                            \e[00m"
    echo ""
    echo -e "\e[00;33m      Inspecting the Linux so you don't have to.\e[00m"
    echo -e "\e[00;90m                     v$version\e[00m"
    echo ""
    echo -e "\e[00;31m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\e[00m"
    echo ""
}

usage() {
    banner
    echo -e "\e[00;33mUSAGE:\e[00m"
    echo "  ./$script_name.sh [OPTIONS]"
    echo ""
    echo -e "\e[00;33mOPTIONS:\e[00m"
    echo "  -k <keyword>    Search for keyword in config/log files"
    echo "  -r <name>       Create a private report with a date suffix (no overwrite)"
    echo "  -t              Enable thorough/deep scan mode"
    echo "  -f              Fast mode (skip delays - use with caution)"
    echo "  -q              Write report only (requires -r)"
    echo "  -i              Inspect versions (adds version inventory to report)"
    echo "  -h              Display this help message"
    echo ""
    echo -e "\e[00;33mEXAMPLES:\e[00m"
    echo "  ./$script_name.sh                    # Basic scan"
    echo "  ./$script_name.sh -t                 # Thorough scan"
    echo "  ./$script_name.sh -i -r report       # Scan with version inventory"
    echo ""
    echo -e "\e[00;31m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\e[00m"
    echo ""
}

#=============================================================================
# HEADER
#=============================================================================
header() {
    if [[ $QUIET_MODE != 1 ]]; then
        banner
    fi
}

#=============================================================================
# DEBUG INFO
#=============================================================================
debug_info() {
    if [ "$QUIET_MODE" = "1" ]; then
        # Minimal header for quiet mode
        echo "=== LINSPECTOR AUDIT ==="
        echo "Date: $(date)"
        echo "Host: $(hostname)"
        echo "User: $(whoami)"
        echo ""
        return
    fi
    
    echo "[-] Debug Info"
    
    [ -n "$keyword" ] && echo "[+] Keyword search enabled"
    [ "$report" ] && echo "[+] Report name: $report"
    
    if [ "$thorough" = "1" ]; then
        echo "[+] Thorough tests: Enabled"
    else
        echo -e "\e[00;33m[+] Thorough tests: Disabled\e[00m"
    fi
    
    echo "[+] Resource optimization: Enabled (delays: ${SECTION_DELAY}s/${FIND_DELAY}s)"
    echo "[+] Running as user: $(whoami) (UID: $EUID)"
    if (( EUID == 0 )); then
        echo "[+] Running as root"
    else
        echo "[+] Running as a regular user. Access depends on file permissions."
    fi
    echo -e "\n\e[00;33mScan started at: $(date)\e[00m\n"
}

#=============================================================================
# Existing file review categories
binarylist='aria2c\|arp\|ash\|awk\|base64\|bash\|busybox\|cat\|chmod\|chown\|cp\|csh\|curl\|cut\|dash\|date\|dd\|diff\|dmsetup\|docker\|ed\|emacs\|env\|expand\|expect\|file\|find\|flock\|fmt\|fold\|ftp\|gawk\|gdb\|gimp\|git\|grep\|head\|ht\|iftop\|ionice\|ip$\|irb\|jjs\|jq\|jrunscript\|ksh\|ld.so\|ldconfig\|less\|logsave\|lua\|make\|man\|mawk\|more\|mv\|mysql\|nano\|nawk\|nc\|netcat\|nice\|nl\|nmap\|node\|od\|openssl\|perl\|pg\|php\|pic\|pico\|python\|readelf\|rlwrap\|rpm\|rpmquery\|rsync\|ruby\|run-parts\|rvim\|scp\|script\|sed\|setarch\|sftp\|sh\|shuf\|socat\|sort\|sqlite3\|ssh$\|start-stop-daemon\|stdbuf\|strace\|systemctl\|tail\|tar\|taskset\|tclsh\|tee\|telnet\|tftp\|time\|timeout\|ul\|unexpand\|uniq\|unshare\|vi\|vim\|watch\|wget\|wish\|xargs\|xxd\|zip\|zsh'

declare -A SUID_REVIEW_NAMES=(
    [find]=1 [vim]=1 [vi]=1 [nmap]=1 [awk]=1 [perl]=1
    [python]=1 [python3]=1 [ruby]=1 [less]=1 [more]=1 [nano]=1
    [cp]=1 [mv]=1 [tar]=1 [zip]=1 [git]=1 [docker]=1
    [env]=1 [ed]=1 [node]=1 [bash]=1 [sh]=1 [dash]=1
    [php]=1 [wget]=1 [curl]=1 [nc]=1 [netcat]=1 [socat]=1
    [ssh]=1 [man]=1 [expect]=1 [ftp]=1 [gdb]=1 [lua]=1
    [irb]=1 [mysql]=1 [psql]=1 [make]=1 [systemctl]=1 [screen]=1
    [tmux]=1 [strace]=1 [taskset]=1 [time]=1 [timeout]=1 [watch]=1
    [xargs]=1 [sed]=1 [grep]=1 [rvim]=1 [emacs]=1 [gimp]=1
)
declare -A WRITABLE_PATH_SEVERITY=(
    ["/etc/passwd"]=CRITICAL
    ["/etc/shadow"]=CRITICAL
    ["/etc/sudoers"]=CRITICAL
    ["/etc/sudoers.d"]=CRITICAL
    ["/etc/ld.so.preload"]=CRITICAL
    ["/etc/cron.d"]=HIGH
    ["/etc/cron.daily"]=HIGH
    ["/etc/cron.hourly"]=HIGH
    ["/etc/cron.monthly"]=HIGH
    ["/etc/cron.weekly"]=HIGH
    ["/etc/systemd/system"]=HIGH
    ["/etc/init.d"]=HIGH
    ["/usr/local/bin"]=HIGH
    ["/usr/local/sbin"]=HIGH
    ["/opt"]=MEDIUM
    ["/var/www"]=MEDIUM
    ["/home/.ssh"]=MEDIUM
)
#=============================================================================
# SYSTEM INFO
#=============================================================================
system_info() {
    echo -e "\e[00;33m### SYSTEM ##############################################\e[00m"
    
    exec_print "\e[00;31m[-] Kernel information:\e[00m" uname -a
    exec_print "\e[00;31m[-] Kernel information (continued):\e[00m" cat /proc/version
    exec_print "\e[00;31m[-] Specific release information:\e[00m" cat /etc/*-release
    exec_print "\e[00;31m[-] Hostname:\e[00m" hostname
    
    pause
}

#=============================================================================
# USER INFO
#=============================================================================
user_info() {
    echo -e "\e[00;33m### USER/GROUP ##########################################\e[00m"
    
    exec_print "\e[00;31m[-] Current user/group info:\e[00m" id
    exec_print "\e[00;31m[-] Users that have previously logged onto the system:\e[00m" sh -c "lastlog 2>/dev/null | grep -v 'Never'"
    exec_print "\e[00;31m[-] Who else is logged on:\e[00m" who
    
    # Optimized group info - process in chunks to save memory
    echo -e "\e[00;31m[-] Group memberships:\e[00m"
    cut -d":" -f1 /etc/passwd 2>/dev/null | while read -r user; do
        id "$user" 2>/dev/null
    done
    echo ""
    
    # Account identifiers are useful for review. Never emit password fields.
    exec_print "\e[00;31m[-] Accounts (name, UID, GID, home, shell):\e[00m" cut -d: -f1,3,4,6,7 /etc/passwd
    if can_read /etc/shadow; then
        echo "[i] Shadow file readable (contents omitted)"
    else
        echo "[i] Shadow file unavailable"
    fi
    
    # Root accounts
    exec_print "\e[00;31m[-] Super user account(s):\e[00m" sh -c "grep -v -E '^#' /etc/passwd 2>/dev/null | awk -F: '\$3 == 0 { print \$1}'"
    
    # Sudoers
    if can_read /etc/sudoers; then
        exec_print "\e[00;31m[-] Sudoers configuration (condensed):\e[00m" sh -c "grep -v -e '^$' /etc/sudoers 2>/dev/null | grep -v '#'"
    elif [ "$QUIET_MODE" != "1" ]; then
        echo -e "\e[00;90m[i] Cannot read /etc/sudoers (requires root privileges)\e[00m"
        echo ""
    fi
    
    # SSH root login
    local sshrootlogin
    sshrootlogin=$(grep "PermitRootLogin " /etc/ssh/sshd_config 2>/dev/null | grep -v "#" | awk '{print $2}')
    if [ "$sshrootlogin" = "yes" ]; then
        echo -e "\e[00;31m[-] Root is allowed to login via SSH\e[00m"
        grep "PermitRootLogin " /etc/ssh/sshd_config 2>/dev/null | grep -v "#"
        echo ""
    fi
    
    # Home directory permissions
    exec_print "\e[00;31m[-] Home directory permissions:\e[00m" ls -ahl /home/
    
    # Root home directory
    if can_read /root/; then
        echo -e "\e[00;33m[+] We can read root's home directory!\e[00m"
        ls -ahl /root/ 2>/dev/null
        echo ""
    elif [ "$QUIET_MODE" != "1" ]; then
        echo -e "\e[00;90m[i] Cannot read /root/ directory (requires root privileges)\e[00m"
        echo ""
    fi
    
    pause
}

#=============================================================================
# ENVIRONMENTAL INFO
#=============================================================================
environmental_info() {
    echo -e "\e[00;33m### ENVIRONMENTAL #######################################\e[00m"
    
    exec_print "\e[00;31m[-] SELinux status:\e[00m" sestatus
    exec_print "\e[00;31m[-] Available shells:\e[00m" cat /etc/shells
    exec_print "\e[00;31m[-] Current umask value:\e[00m" sh -c "umask -S 2>/dev/null; umask 2>/dev/null"
    exec_print "\e[00;31m[-] Password policy:\e[00m" sh -c "grep '^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD' /etc/login.defs 2>/dev/null"
    
    pause
}

#=============================================================================
# JOB INFO
#=============================================================================
job_info() {
    echo -e "\e[00;33m### JOBS/TASKS ##########################################\e[00m"
    
    exec_print "\e[00;31m[-] Cron jobs:\e[00m" ls -la /etc/cron*
    
    # World-writable cron jobs (limited search)
    local cronjobwwperms
    cronjobwwperms=$(safe_find /etc/cron* -perm -0002 -type f -exec ls -la {} \; 2>/dev/null)
    print_if_exists "\e[00;33m[+] World-writable cron jobs:\e[00m" "$cronjobwwperms"
    # Cache for the review
    [ -n "$cronjobwwperms" ] && CACHED_WRITABLE_CRONS="$cronjobwwperms"
    
    exec_print "\e[00;31m[-] Anacron file:\e[00m" ls -la /etc/anacrontab
    
    # Systemd timers
    if [ "$thorough" = "1" ]; then
        exec_print "\e[00;31m[-] Systemd timers (all):\e[00m" systemctl list-timers --all
    else
        exec_print "\e[00;31m[-] Systemd timers:\e[00m" sh -c "systemctl list-timers 2>/dev/null | head -n -1"
    fi
    
    pause
}

#=============================================================================
# NETWORKING INFO
#=============================================================================
networking_info() {
    echo -e "\e[00;33m### NETWORKING ##########################################\e[00m"
    
    # Network info - try ifconfig first, then ip
    local nicinfo
    nicinfo=$(/sbin/ifconfig -a 2>/dev/null)
    if [ -z "$nicinfo" ]; then
        nicinfo=$(/sbin/ip a 2>/dev/null)
    fi
    print_if_exists "\e[00;31m[-] Network and IP info:\e[00m" "$nicinfo"
    
    # ARP
    local arpinfo
    arpinfo=$(arp -a 2>/dev/null)
    if [ -z "$arpinfo" ]; then
        arpinfo=$(ip n 2>/dev/null)
    fi
    print_if_exists "\e[00;31m[-] ARP history:\e[00m" "$arpinfo"
    
    exec_print "\e[00;31m[-] Nameserver(s):\e[00m" sh -c "grep 'nameserver' /etc/resolv.conf 2>/dev/null"
    
    # Default route
    local defroute
    defroute=$(route 2>/dev/null | grep default)
    if [ -z "$defroute" ]; then
        defroute=$(ip r 2>/dev/null | grep default)
    fi
    print_if_exists "\e[00;31m[-] Default route:\e[00m" "$defroute"
    
    # Listening ports - try netstat first, then ss
    local tcpservs
    tcpservs=$(netstat -ntpl 2>/dev/null)
    if [ -z "$tcpservs" ]; then
        tcpservs=$(ss -t -l -n 2>/dev/null)
    fi
    print_if_exists "\e[00;31m[-] Listening TCP:\e[00m" "$tcpservs"
    
    local udpservs
    udpservs=$(netstat -nupl 2>/dev/null)
    if [ -z "$udpservs" ]; then
        udpservs=$(ss -u -l -n 2>/dev/null)
    fi
    print_if_exists "\e[00;31m[-] Listening UDP:\e[00m" "$udpservs"
    
    pause
}

#=============================================================================
# SERVICES INFO
#=============================================================================
services_info() {
    echo -e "\e[00;33m### SERVICES ############################################\e[00m"
    
    # Command arguments may contain secrets.
    exec_print "\e[00;31m[-] Running processes:\e[00m" ps -eo user,pid,comm
    echo ""
    
    exec_print "\e[00;31m[-] /etc/init.d/ binary permissions:\e[00m" ls -la /etc/init.d
    
    # Init.d files not belonging to root (limited)
    local initdperms
    initdperms=$(safe_find /etc/init.d/ \! -uid 0 -type f -exec ls -la {} \;)
    print_if_exists "\e[00;31m[-] /etc/init.d/ files not belonging to root:\e[00m" "$initdperms"
    
    # Systemd files - limited depth to prevent massive output
    if [ "$thorough" = "1" ]; then
        echo -e "\e[00;31m[-] /lib/systemd/* config files (limited):\e[00m"
        ls -lh /lib/systemd/ 2>/dev/null | head -30
        echo ""
    fi
    
    pause
}

#=============================================================================
# SOFTWARE CONFIGS
#=============================================================================
software_configs() {
    echo -e "\e[00;33m### SOFTWARE ############################################\e[00m"
    
    exec_print "\e[00;31m[-] Sudo version:\e[00m" sh -c "sudo -V 2>/dev/null | grep 'Sudo version'"
    exec_print "\e[00;31m[-] MYSQL version:\e[00m" mysql --version
    exec_print "\e[00;31m[-] Postgres version:\e[00m" psql -V
    exec_print "\e[00;31m[-] Apache version:\e[00m" sh -c "apache2 -v 2>/dev/null || httpd -v 2>/dev/null"
    
    # htpasswd files (limited search)
    if [ "$thorough" = "1" ]; then
        echo -e "\e[00;31m[-] Searching for htpasswd files...\e[00m"
        safe_find / -maxdepth "$MAX_FIND_DEPTH" -name .htpasswd -type f 2>/dev/null | while read -r htfile; do
            echo "Found: $htfile"
        done
        echo ""
    fi
    
    pause
}

#=============================================================================
# INTERESTING FILES
#=============================================================================
interesting_files() {
    echo -e "\e[00;33m### INTERESTING FILES ###################################\e[00m"
    
    # Useful binaries
    echo -e "\e[00;31m[-] Useful file locations:\e[00m"
    for bin in nc netcat wget nmap gcc curl python python3 perl; do
        command -v "$bin" 2>/dev/null
    done
    echo ""
    
    # Sensitive files permissions
    echo -e "\e[00;31m[-] Sensitive file permissions:\e[00m"
    ls -la /etc/passwd /etc/group /etc/profile /etc/shadow /etc/master.passwd 2>/dev/null
    echo ""
    
    # SUID files - OPTIMIZED: use -maxdepth and limit results
    # Cache results to avoid duplication in the review
    echo -e "\e[00;31m[-] SUID files (limited to $MAX_FIND_RESULTS):\e[00m"
    local suid_output
    suid_output=$(safe_find / -maxdepth "$MAX_FIND_DEPTH" -perm -4000 -type f 2>/dev/null)
    
    # Store in cache
    while IFS= read -r suidfile; do
        [ -n "$suidfile" ] && CACHED_SUID_FILES+=("$suidfile")
    done <<< "$suid_output"
    
    # Display with ls -la
    echo "$suid_output" | while read -r suidfile; do
        [ -n "$suidfile" ] && ls -la "$suidfile" 2>/dev/null
    done
    echo ""
    
    # Interesting SUID files
    echo -e "\e[00;31m[-] Checking for interesting SUID binaries...\e[00m"
    for suidfile in "${CACHED_SUID_FILES[@]}"; do
        if echo "$suidfile" | grep -qw "$binarylist"; then
            echo -e "\e[00;33m[+] Interesting SUID: $suidfile\e[00m"
        fi
    done
    echo ""
    
    # SGID files - limited
    echo -e "\e[00;31m[-] SGID files (limited):\e[00m"
    safe_find / -maxdepth "$MAX_FIND_DEPTH" -perm -2000 -type f -exec ls -la {} \; | head -50
    echo ""
    
    # Capabilities
    local cap_output
    cap_output=$(getcap -r / 2>/dev/null || /sbin/getcap -r / 2>/dev/null)
    print_if_exists "\e[00;31m[-] Files with POSIX capabilities:\e[00m" "$cap_output"
    
    # Cache for the review (store in associative array: binary -> capabilities)
    if [ -n "$cap_output" ]; then
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            local binary=$(echo "$line" | awk '{print $1}')
            local caps=$(echo "$line" | awk '{print $3}' | tr -d '+')
            [ -n "$binary" ] && [ -n "$caps" ] && CACHED_CAPABILITIES["$binary"]="$caps"
        done <<< "$cap_output"
    fi
    
    pause
    
    # Thorough-only checks with resource management
    if [ "$thorough" = "1" ]; then
        echo -e "\e[00;31m[-] Running thorough file checks (resource-managed)...\e[00m"
        
        # Private keys in /home only
        echo -e "\e[00;31m[-] Searching for private keys in /home...\e[00m"
        grep -rIl "PRIVATE KEY-----" /home 2>/dev/null | head -20
        echo ""
        
        # AWS keys
        echo -e "\e[00;31m[-] Searching for AWS keys in /home...\e[00m"
        grep -rIli "aws_secret_access_key" /home 2>/dev/null | head -20
        echo ""
        
        # Git credentials
        echo -e "\e[00;31m[-] Git credentials:\e[00m"
        safe_find /home -maxdepth 4 -name ".git-credentials" -type f
        echo ""
        
        # World-writable files - focus on critical paths and cache results
        echo -e "\e[00;31m[-] World-writable files in critical paths:\e[00m"
        # Sample selected directories for the review
        while IFS= read -r wwfile; do
            CACHED_WRITABLE_CRITICAL+=("$wwfile")
            ls -la "$wwfile" 2>/dev/null
        done < <(find /etc /usr/local/bin /usr/local/sbin /opt -maxdepth 3 -perm -0002 -type f 2>/dev/null | head -40)
        
        # Also show sample from /home and /var/www if in thorough mode
        while IFS= read -r wwfile; do
            CACHED_WRITABLE_CRITICAL+=("$wwfile")
            ls -la "$wwfile" 2>/dev/null
        done < <(find /home /var/www -maxdepth 3 -perm -0002 -type f 2>/dev/null | head -10)
        echo ""
        
        pause
    fi
    
    # History files
    exec_print "\e[00;31m[-] Current user's history files:\e[00m" ls -la ~/.*_history
    
    if ls -la /root/.*_history >/dev/null 2>&1; then
        echo -e "\e[00;33m[+] Root's history files are accessible!\e[00m"
        ls -la /root/.*_history 2>/dev/null
        echo ""
    fi
    
    # Conf files in /etc (limited)
    exec_print "\e[00;31m[-] Config files in /etc:\e[00m" sh -c "find /etc/ -maxdepth 1 -name '*.conf' -type f -exec ls -la {} \; 2>/dev/null | head -30"
    
    # Keyword search - optimized
    if [ -n "$keyword" ]; then
        echo -e "\e[00;31m[-] Searching for keyword in config files...\e[00m"
        safe_find / -maxdepth 4 -name "*.conf" -type f -exec grep -Il -- "$keyword" {} \; 2>/dev/null
        echo ""
        
        echo -e "\e[00;31m[-] Searching for keyword in log files...\e[00m"
        safe_find /var/log -maxdepth 3 -name "*.log" -type f -exec grep -Il -- "$keyword" {} \; 2>/dev/null
        echo ""
    fi
    
    pause
}

#=============================================================================
# DOCKER CHECKS
#=============================================================================
docker_checks() {
    echo -e "\e[00;33m### DOCKER/CONTAINER CHECKS #############################\e[00m"
    
    # Are we in a Docker container?
    if grep -qi docker /proc/self/cgroup 2>/dev/null || [ -f /.dockerenv ]; then
        echo -e "\e[00;33m[+] Looks like we're in a Docker container\e[00m"
        echo ""
        IN_DOCKER_CONTAINER=1
    fi
    
    # Are we a Docker host?
    if command -v docker >/dev/null 2>&1; then
        echo -e "\e[00;31m[-] Docker version:\e[00m"
        docker --version 2>/dev/null
        echo -e "\e[00;31m[-] Docker containers:\e[00m"
        docker ps -a --format "table {{.ID}}\t{{.Image}}\t{{.Status}}\t{{.Names}}" 2>/dev/null
        echo ""
    fi
    
    # Docker group membership
    if id 2>/dev/null | grep -qi docker; then
        echo -e "\e[00;33m[+] We're a member of the docker group!\e[00m"
        echo ""
        IN_DOCKER_GROUP=1
    fi
    
    # LXC/LXD checks
    if grep -qa container=lxc /proc/1/environ 2>/dev/null; then
        echo -e "\e[00;33m[+] Looks like we're in a LXC container\e[00m"
        echo ""
    fi
    
    if id 2>/dev/null | grep -qi lxd; then
        echo -e "\e[00;33m[+] We're a member of the lxd group!\e[00m"
        echo ""
        IN_LXD_GROUP=1
    fi
    
    pause
}

#=============================================================================
# REVIEW SUMMARY
#=============================================================================
# Each item stays intact, including its supporting text. The renderer owns
# the counts, so neither a pipeline nor a check's exit status decides them.
record_finding() {
    local severity=$1 item=$2 detail=${3:-}
    if [[ -n $detail ]]; then
        item+=$'\n    '"${detail//$'\n'/$'\n    '}"
    fi
    case $severity in
        CRITICAL) critical_rows+=("$item") ;;
        HIGH)     high_rows+=("$item") ;;
        MEDIUM)   medium_rows+=("$item") ;;
        *) printf 'Unknown review severity: %s\n' "$severity" >&2; return 1 ;;
    esac
}

print_section() {
    local severity=$1
    shift
    printf '\n### %s (%d) ###\n' "$severity" "$#"
    local item
    for item in "$@"; do
        printf '[%s] %s\n' "$severity" "$item"
    done
}

review_permissions() {
    local suidfile binary pathdir caps
    for suidfile in "${CACHED_SUID_FILES[@]}"; do
        binary=${suidfile##*/}
        if [[ -n ${SUID_REVIEW_NAMES[$binary]:-} ]]; then
            record_finding HIGH "Review setuid file permissions" "$suidfile"
        fi
    done

    # Ordinary write access as root is expected.
    if (( EUID != 0 )); then
        for pathdir in /etc/passwd /etc/shadow; do
            if [[ -w $pathdir ]]; then
                record_finding CRITICAL "Account file writable by current user" "$pathdir"
            fi
        done
    fi
    # Check for current directory in PATH
    if echo "$CACHED_PATH" | grep -qE '(^|:)\.($|:)|::'; then
        record_finding HIGH "Current directory in PATH"
    fi
    if (( EUID != 0 )); then
        local -a directories
        IFS=: read -ra directories <<< "$CACHED_PATH"
        for pathdir in "${directories[@]}"; do
            if [[ -w $pathdir ]]; then
                record_finding MEDIUM "PATH directory writable by current user" "$pathdir"
                break
            fi
        done
    fi
    for binary in "${!CACHED_CAPABILITIES[@]}"; do
        caps="${CACHED_CAPABILITIES[$binary]}"
        
        case "$caps" in
            *cap_setuid*) record_finding CRITICAL "Review file capabilities" "$binary ($caps)" ;;
            *cap_dac_read_search*|*cap_sys_admin*) record_finding HIGH "Review file capabilities" "$binary ($caps)" ;;
            *cap_sys_ptrace*|*cap_dac_override*) record_finding MEDIUM "Review file capabilities" "$binary ($caps)" ;;
        esac
    done
}

review_schedules() {
    # Check cached writable crons
    if [ -n "$CACHED_WRITABLE_CRONS" ]; then
        record_finding HIGH "World-writable cron files" "$(head -5 <<< "$CACHED_WRITABLE_CRONS")"
    fi
    if grep -rI "tar.*\*" /etc/cron* 2>/dev/null | head -3 | grep -q .; then
        record_finding MEDIUM "Review wildcard use in scheduled archives"
    fi
}

review_writable_files() {
    local wwfile pattern critical_dir
    local -A reported_patterns=()
    if (( ${#CACHED_WRITABLE_CRITICAL[@]} == 0 )); then
        return 0
    fi
    # Process each writable file
    for wwfile in "${CACHED_WRITABLE_CRITICAL[@]}"; do
        for pattern in "${!WRITABLE_PATH_SEVERITY[@]}"; do
            if [[ $wwfile == "$pattern" || $wwfile == "$pattern/"* ]]; then
                if [[ -z ${reported_patterns[$pattern]:-} ]]; then
                    reported_patterns[$pattern]=1
                    record_finding "${WRITABLE_PATH_SEVERITY[$pattern]}" "World-writable file under $pattern" "$wwfile"
                fi
                break
            fi
        done
    done

    if (( EUID != 0 )); then
        for critical_dir in /etc/cron.d /etc/systemd/system /usr/local/bin /usr/local/sbin; do
            if [[ -d $critical_dir && -w $critical_dir && -z ${reported_patterns[$critical_dir]:-} ]]; then
                record_finding HIGH "Directory writable by current user" "$critical_dir"
            fi
        done
    fi
}

review_services() {
    if (( EUID != 0 )) && [[ -w /var/run/docker.sock ]]; then
        record_finding CRITICAL "Review Docker socket permissions"
    fi
    if [[ $IN_DOCKER_GROUP == 1 ]]; then
        record_finding CRITICAL "Review Docker group membership"
    fi
    if [[ $IN_LXD_GROUP == 1 ]]; then
        record_finding CRITICAL "Review LXD group membership"
    fi
    if can_read /etc/exports && grep -v '^#' /etc/exports 2>/dev/null | grep -q "no_root_squash"; then
        record_finding HIGH "Review root mapping in NFS exports"
    fi
}

review_summary() {
    # Bash functions called here share these local arrays for this report only.
    local -a critical_rows=() high_rows=() medium_rows=()
    review_permissions
    review_schedules
    review_writable_files
    review_services

    printf '\n=== CONFIGURATION REVIEW ===\n'
    print_section CRITICAL "${critical_rows[@]}"
    print_section HIGH "${high_rows[@]}"
    print_section MEDIUM "${medium_rows[@]}"
    printf '\nTotal findings: %d\n' "$((${#critical_rows[@]} + ${#high_rows[@]} + ${#medium_rows[@]}))"
    echo "Counts reflect displayed observations only. Coverage and patch status require review."
    pause
}

#=============================================================================
# VERSION INVENTORY REPORT (shown with -i flag)
#=============================================================================
version_inventory_report() {
    if [ "$INSPECT_VERSIONS" != "1" ]; then
        return
    fi
    
    # Collect all versions first
    VERSION_INVENTORY=()
    collect_all_versions
    
    echo ""
    if [ "$QUIET_MODE" = "1" ]; then
        echo "============================================================"
        echo "           VERSION INVENTORY REPORT"
        echo "============================================================"
    else
        echo -e "\e[00;35m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\e[00m"
        echo -e "\e[00;35m         📦 VERSION INVENTORY REPORT\e[00m"
        echo -e "\e[00;35m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\e[00m"
    fi
    echo ""
    echo "Collected at: $(date)"
    echo "Hostname: $(hostname)"
    echo ""
    
    if [ "$QUIET_MODE" = "1" ]; then
        echo "------------------------------------------------------------"
        printf "%-20s | %-15s | %s\n" "COMPONENT" "VERSION" "SOURCE"
        echo "------------------------------------------------------------"
    else
        echo -e "\e[00;90m------------------------------------------------------------\e[00m"
        printf "\e[00;33m%-20s\e[00m | \e[00;32m%-15s\e[00m | \e[00;90m%s\e[00m\n" "COMPONENT" "VERSION" "SOURCE"
        echo -e "\e[00;90m------------------------------------------------------------\e[00m"
    fi
    
    # Sort and display all collected versions
    for component in "${!VERSION_INVENTORY[@]}"; do
        local data="${VERSION_INVENTORY[$component]}"
        local ver=${data%%|*}
        local src=${data#*|}
        
        if [ "$QUIET_MODE" = "1" ]; then
            printf "%-20s | %-15s | %s\n" "$component" "$ver" "$src"
        else
            printf "%-20s | \e[00;32m%-15s\e[00m | \e[00;90m%s\e[00m\n" "$component" "$ver" "$src"
        fi
    done | sort
    
    echo ""
    if [ "$QUIET_MODE" = "1" ]; then
        echo "------------------------------------------------------------"
        echo "Total components found: ${#VERSION_INVENTORY[@]}"
        echo "------------------------------------------------------------"
    else
        echo -e "\e[00;90m------------------------------------------------------------\e[00m"
        echo -e "\e[00;33mTotal components found:\e[00m ${#VERSION_INVENTORY[@]}"
        echo -e "\e[00;90m------------------------------------------------------------\e[00m"
    fi
    
    echo "Patch status unverified. Compare package builds with distribution advisories."
    pause
}

#=============================================================================
# FOOTER
#=============================================================================
footer() {
    if [ "$QUIET_MODE" = "1" ]; then
        # Minimal footer for quiet mode (still goes to report)
        echo ""
        echo "=== SCAN COMPLETE ==="
        echo "Finished: $(date)"
        echo "Target: $(hostname)"
        return
    fi
    echo ""
    echo -e "\e[00;31m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\e[00m"
    echo ""
    echo -e "\e[00;32m  ✓ SCAN COMPLETE\e[00m"
    echo ""
    echo -e "\e[00;90m  Finished at: $(date)\e[00m"
    echo -e "\e[00;90m  $script_name v$version - Resource-optimized scan\e[00m"
    echo ""
    echo -e "\e[00;36m  Inspecting the Linux so you don't have to.\e[00m"
    echo ""
    echo -e "\e[00;31m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\e[00m"
    echo ""
}

#=============================================================================
# MAIN EXECUTION
#=============================================================================
call_each() {
    header
    debug_info
    system_info
    user_info
    environmental_info
    job_info
    networking_info
    services_info
    software_configs
    interesting_files
    docker_checks
    version_inventory_report  # Version inspection report (if -i enabled)
    review_summary
    footer
}

# Use a private file in the destination directory. Linking it into place
# only after a successful write prevents clobbering a concurrent report.
write_report() (
    local destination=$1 tmp
    if [[ -e $destination || -L $destination ]]; then
        printf 'Error: report already exists: %s\n' "$destination" >&2
        return 1
    fi
    tmp=$(mktemp -- "${destination}.tmp.XXXXXXXX") || return 1
    trap 'rm -f -- "$tmp"' EXIT
    if [[ $QUIET_MODE == 1 ]]; then
        exec >/dev/null
    fi
    set -o pipefail
    call_each | tee -- "$tmp" || return 1
    ln -T -- "$tmp" "$destination"
)

# Sourcing the script loads the functions without starting a scan.
[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0

# Parse command line options
while getopts "k:r:e:stfqih" option; do
    case "${option}" in
        k) keyword=${OPTARG};;
        r) [[ -n $OPTARG ]] || { echo "Error: -r requires a report name" >&2; exit 2; }
           report="$OPTARG-$(date +%d-%m-%y)";;
        e|s) echo "Error: -$option is unsupported. Use -r for a report. No password is needed." >&2; exit 2;;
        t) thorough=1;;
        f) SECTION_DELAY=0; FIND_DELAY=0;;  # Fast mode
        q) QUIET_MODE=1;;
        i) INSPECT_VERSIONS=1;;             # Version inspection mode
        h) usage; exit 0;;
        *) usage; exit 1;;
    esac
done

# Quiet mode requires a report file
if [ "$QUIET_MODE" = "1" ] && [ -z "$report" ]; then
    echo "Error: Quiet mode (-q) requires a report file (-r)" >&2
    exit 1
fi

# Set low priority for entire script if enabled
if [ "$LOW_PRIORITY" = "1" ]; then
    renice 19 $$ >/dev/null 2>&1
    ionice -c 3 -p $$ >/dev/null 2>&1
fi

if [[ -z $report ]]; then
    call_each
else
    write_report "$report"
fi
