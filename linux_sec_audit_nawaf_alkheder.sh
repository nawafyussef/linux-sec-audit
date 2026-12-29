#!/bin/bash

out=reports
json=false
PASS_c=0
FAIL_c=0
INFO_c=0
TOTAL_c=0
WARN_c=0
HIGH_c=0
CRITICAL_c=0

json_escape(){
local s="$1"

s="${s//\\/\\\\}"	#\
s="${s//\"/\\\"}"	#"
s=${s//$'\n'/\\n}	#\n
s=${s//$'\t'/\\t}	#\t
s=${s//$'\r'/}		#\r

printf '%s' "$s" 
}
 
record_finding(){
local id="$1"
local title="$2"
local status="$3"
local severity="$4"
local evidence="$5"
local recommendation="$6"

case "$status" in
	PASS) 
	((PASS_c++));;
	
	FAIL) 
	((FAIL_c++));;

	WARN) 
	((WARN_c++));;

	INFO) 
	((INFO_c++));;

	*) echo "Invalid status: $status">&2 
	exit 1;;
esac

case "$severity" in
	LOW|MED) ;;
	
	HIGH) 
	if [[ "$status" == "FAIL" || "$status" == "WARN" ]];then
		((HIGH_c++))
	fi;;
	
	CRITICAL) 
	if [[ "$status" == "FAIL" || "$status" == "WARN" ]];then
		((CRITICAL_c++))
	fi;;
	
	*) echo "Invalid severity: $severity">&2 
	exit 1;;
esac

TOTAL_c=$((TOTAL_c + 1))

if [[ "$json" == "true" ]];then

	if [ "$TOTAL_c" -gt 1 ];then
		echo ",">>"$out"/findings.json
	fi
	
	cat <<EOF >>"$out"/findings.json
	{
	"id" : "$(json_escape "$id")",
	"title" : "$(json_escape "$title")",
	"status" : "$(json_escape "$status")",
	"severity" : "$(json_escape "$severity")",
	"evidence" : "$(json_escape "$evidence")",
	"recommendation" : "$(json_escape "$recommendation")"
	}
EOF
fi

echo "### $id : $title
- **Status :** $status
- **Severity :** $severity
- **Evidence :** $evidence
- **Recommendation :** $recommendation

---

" >>"$out"/report.md
}

check_system_info(){
local os
local kernel="$(uname -r)"
local id="$(id -u)"
local priv
local rec
local evidence

if [ -r /etc/os-release ];then
	os="$(grep '^PRETTY_NAME=' /etc/os-release | cut -d= -f2 | tr -d '"')"

else 
	os="Unknown OS"
fi
	
if [ "$id" -eq 0 ];then
	priv="root (UID 0)"
	rec="Keep system and kernel packages updated."
	
else
	priv="non-root ($(whoami), UID : $id)"
	rec="Run with sudo for full audit coverage (e.g., /etc/shadow). Keep packages updated."
fi

evidence="OS: $os | Kernel: $kernel | User: $priv"
record_finding "SYS-001" "System Information and Execution Privileges" "INFO" "LOW" "$evidence" "$rec"

}

check_accounts(){
#---------------------USR-001--------------------
local uid0="$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd | paste -sd, -)"

if [ -z "$uid0" ];then
	record_finding "USR-001" "Non-Root UID 0 Accounts" "PASS" "CRITICAL" "Only root has UID 0" "No action needed"
	
else 
	record_finding "USR-001" "Non-Root UID 0 Accounts" "FAIL" "CRITICAL" "Extra UID 0 accounts: $uid0" "Review and remove unauthorized UID 0 privileges"
fi


#---------------------USR-002--------------------
local passwd_perm="$(stat -c '%a %U:%G' /etc/passwd)"
local shadow_perm="$(stat -c '%a %U:%G' /etc/shadow)"

if [[ "$passwd_perm" == "644 root:root" && ( "$shadow_perm" == "640 root:shadow" || "$shadow_perm" == "600 root:shadow" || "$shadow_perm" == "600 root:root" || "$shadow_perm" == "000 root:root" ) ]];then
	record_finding "USR-002" "Sensitive Identity File Permissions" "PASS" "CRITICAL" "pass_perm : $passwd_perm ,shadow_perm : $shadow_perm" "No action needed"
else
	record_finding "USR-002" "Sensitive Identity File Permissions" "FAIL" "CRITICAL" "pass_perm : $passwd_perm ,shadow_perm : $shadow_perm" "Change permissions \"chmod 644 /etc/passwd && chmod 640 /etc/shadow \""
fi

#---------------------USR-003--------------------
local empty_pw

if [ ! -r /etc/shadow ];then 
	record_finding "USR-003" "Accounts with Empty Passwords" "WARN" "LOW" "Cannot read /etc/shadow (insufficient privileges)" "Re-run the audit with sudo to inspect /etc/shadow"
else
	empty_pw="$(awk -F: '$2 == "" {print $1}' /etc/shadow | paste -sd, -)"
		if [ -z "$empty_pw" ];then
			record_finding "USR-003" "Accounts with Empty Passwords" "PASS" "CRITICAL" "No accounts with empty passwords found in /etc/shadow" "No action needed"
		else
			record_finding "USR-003" "Accounts with Empty Passwords" "FAIL" "CRITICAL" "Accounts with empty passwords: $empty_pw" "Set strong passwords or lock these accounts immediately (passwd -l)"
		fi
fi
}

check_ssh(){
#---------------------SSH-001--------------------
local root_login

if [ ! -f /etc/ssh/sshd_config ];then
	record_finding "SSH-001" "SSH security" "INFO" "LOW" "/etc/ssh/sshd_config Not found" "No action needed if SSH server is not required"
	return
elif [ ! -r /etc/ssh/sshd_config ];then
	record_finding "SSH-001" "SSH security" "WARN" "LOW" "Cannot read file /etc/ssh/sshd_config" "Re-run the audit with sudo to inspect /etc/ssh/sshd_config"
	return
fi
root_login="$(grep -Ei '^[[:space:]]*PermitRootLogin[[:space:]]+' /etc/ssh/sshd_config | head -n 1 | awk '{print tolower($2)}')"
case "$root_login" in
	"no")
	record_finding "SSH-001" "SSH Root Login Configuration" "PASS" "HIGH" "PermitRootLogin is explicitly set to no" "No action needed"
	;;
	"yes")
	record_finding "SSH-001" "SSH Root Login Configuration" "FAIL" "HIGH" "PermitRootLogin is set to yes" "Set \"PermitRootLogin no\" in /etc/ssh/sshd_config and reload sshd"
	;;
	*)
	record_finding "SSH-001" "SSH Root Login Configuration" "WARN" "MED" "PermitRootLogin is ${root_login:-not explicitly set (default: prohibit-password)}" "Set \"PermitRootLogin no\" in /etc/ssh/sshd_config and reload sshd"
	;;
esac

#---------------------SSH-002--------------------
local pass_auth

pass_auth="$(grep -Ei '^[[:space:]]*PasswordAuthentication[[:space:]]+' /etc/ssh/sshd_config | head -n 1 | awk '{print tolower($2)}')"
case "$pass_auth" in
	"no")
	record_finding "SSH-002" "SSH Password Authentication" "PASS" "HIGH" "PasswordAuthentication is explicitly set to no" "No action needed"
	;;
	"yes")
	record_finding "SSH-002" "SSH Password Authentication" "FAIL" "HIGH" "PasswordAuthentication is set to yes" "Disable password logins (\"PasswordAuthentication no\") and use SSH keys"
	;;
	*)
	record_finding "SSH-002" "SSH Password Authentication" "WARN" "MED" "PasswordAuthentication is ${pass_auth:-not explicitly set (default: yes)}" "Disable password logins (\"PasswordAuthentication no\") and use SSH keys"
	;;
esac
}

check_network(){
#---------------------NET-001--------------------
if ! command -v ss >/dev/null 2>&1; then
	record_finding "NET-001" "Externally Exposed Listening Ports" "WARN" "LOW" "The 'ss' utility is not installed on this system" "Install iproute2 (ss) to inspect listening network sockets" 
	return
fi 

local exposed="$(ss -tulnH | awk '$5 != "" && $5 !~ /^(127\.|\[::1\]|::1)/ {print $1 "(" $5 ")"}' | paste -sd, -)"

if [ -z "$exposed" ];then
	record_finding "NET-001" "Externally Exposed Listening Ports" "PASS" "LOW" "No TCP/UDP services listening on external interfaces" "No action needed" 

else
	record_finding "NET-001" "Externally Exposed Listening Ports" "WARN" "MED" "Exposed listening sockets: $exposed" "Review exposed services, bind internal ones to 127.0.0.1, and restrict access via firewall"
			
fi
}

check_firewall(){
#---------------------FW-001--------------------
if [ "$(id -u)" -ne 0 ]; then
	record_finding "FW-001" "Host Firewall Status" "WARN" "LOW" "Cannot inspect firewall state (insufficient privileges)" "Re-run the audit with sudo to inspect firewall rules"
	return
fi

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
	record_finding "FW-001" "Host Firewall Status" "PASS" "HIGH" "UFW firewall is active" "No action needed"
	return
fi 

if command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -qE 'policy drop|drop|reject'; then
	record_finding "FW-001" "Host Firewall Status" "PASS" "HIGH" "Active nftables ruleset detected" "No action needed"
	return
fi

if command -v iptables >/dev/null 2>&1 && iptables -S 2>/dev/null | grep -qE '^-A |^-P INPUT (DROP|REJECT)'; then
	record_finding "FW-001" "Host Firewall Status" "PASS" "HIGH" "Active iptables firewall rules detected" "No action needed"
	return
fi	

record_finding "FW-001" "Host Firewall Status" "FAIL" "HIGH" "No active host firewall rules detected (checked ufw, nftables, iptables)" "Enable and configure a host firewall (e.g., 'ufw enable' or nftables ruleset)"
}


check_files(){
#---------------------FILE-001--------------------
local risky_suid="$(find /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin -xdev -type f -perm -4000 2>/dev/null | grep -E '/(python[0-9.]*|perl|php|ruby|vim|nano|less|more|find|awk|bash|sh|tar|cp|env|nmap|nc|gdb)$' | paste -sd, -)"

if [ -z "$risky_suid" ];then
	record_finding "FILE-001" "High-Risk SUID Binaries" "PASS" "CRITICAL" "No high-risk SUID binaries (GTFOBins) found in standard paths" "No action needed"

else
	record_finding "FILE-001" "High-Risk SUID Binaries" "FAIL" "CRITICAL" "High-risk SUID binaries detected: $risky_suid" "Remove the SUID bit immediately ('chmod u-s <file>') unless strictly required"
fi	

#---------------------FILE-002--------------------
local ww_files="$(find /etc /usr/bin /usr/sbin /bin /sbin -xdev -type f -perm -0002 2>/dev/null | head -n 10 | paste -sd, -)"

if [ -z "$ww_files" ];then
	record_finding "FILE-002" "World-Writable Files in Critical Paths" "PASS" "HIGH" "No world-writable files found in /etc or system binary directories" "No action needed"

else
	record_finding "FILE-002" "World-Writable Files in Critical Paths" "FAIL" "HIGH" "World-writable system files found (first 10): $ww_files" "Remove world-writable permissions ('chmod o-w <file>') and verify file integrity"
fi	

}

check_cron(){
#---------------------CRON-001--------------------
if [ ! -e /etc/crontab ] && [ ! -d /etc/cron.d ];then
	record_finding "CRON-001" "System Cron Permissions and Ownership" "INFO" "LOW" "System cron paths (/etc/crontab, /etc/cron.d) not found" "No action needed if cron is not installed" 
	return
fi 

local bad_cron="$(find /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly ! -type l \( -perm /0022 -o ! -user root \) 2>/dev/null | head -n 10 | paste -sd, -)"

if [ -z "$bad_cron" ];then
	record_finding "CRON-001" "System Cron Permissions and Ownership" "PASS" "HIGH" "All inspected system cron files and directories are root-owned and not group/world-writable" "No action needed" 
	
else
	record_finding "CRON-001" "System Cron Permissions and Ownership" "FAIL" "HIGH" "Insecure system cron paths detected (first 10): $bad_cron" "Set ownership to root ('chown root:root') and remove group/other write permissions ('chmod go-w')" 
	
fi 

}

#Arguments arrangment -----------------------------------------------------------------------------------------------
while [ $# -ne 0 ];do

	case "$1" in 

		-o)
		if [ -z "$2" ];then

			echo "No Argument Found after -o! \"use --help\"" >&2
			exit 1
		elif [ "${2:0:1}" == "-" ];then
			echo "Wrong Argument \"Enter output directory path after -o\"" >&2
			exit 1
		else
			out="$2"
			shift 2
		fi;;
	
		--help)
		echo "Arguments: 
		--help : help instructions.
		-o [destination] : destination of output directory.
		--json : Enable JSON output" 
		exit 0;;
	
		--json)
		json=true
		shift 1;;

		*)
		echo "Wrong Argument \"use --help\"" >&2
		exit 1;;
	esac
done

#making output directory -----------------------------------------------------------------------------------------------

mkdir -p "$out" 2>/dev/null
if [[ -d "$out" && -w "$out" ]];then
	echo "Using output directory: $out"
else
	echo "Error while creating $out Permission Denied!" >&2
	exit 1
fi
echo "# Linux Security Audit Report
$(date)

">"$out"/report.md

if [[ "$json" == "true" ]];then
	cat <<EOF >"$out"/findings.json
	{
	"date" : "$(json_escape "$(date)")",
	"host" : "$(json_escape "$(hostname)")",
	"user" : "$(json_escape "$(whoami)")",
	"findings" : [
EOF
fi

#TEST -----------------------------------------------------------------------------------------------------------------

# Run Security Checks
check_system_info
check_accounts
check_ssh
check_network
check_firewall
check_files
check_cron

# Generate Summary
echo "user : $(whoami) | working on : $(hostname) | $(date) 

json : $json 
out : $out 
PASS : $PASS_c
INFO : $INFO_c
FAIL! : $FAIL_c
WARN! : $WARN_c
HIGH! : $HIGH_c
CRITICAL! : $CRITICAL_c
TOTAL Findings : $TOTAL_c ">"$out"/summary.txt

echo "Audit complete. See $out/summary.txt"

if [[ "$json" == "true" ]];then
	cat <<EOF >>"$out"/findings.json
	], 
	"summary" : {
	"pass" : $PASS_c,
	"info" : $INFO_c,
	"warn" : $WARN_c,
	"fail" : $FAIL_c,
	"high" : $HIGH_c,
	"critical" : $CRITICAL_c,
	"total" : $TOTAL_c
	}
	}
EOF
echo "JSON report saved to $out/findings.json"
fi

if (( FAIL_c > 0 || HIGH_c > 0 || CRITICAL_c > 0 ));then
	exit 2
else 
	exit 0
fi





