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

echo "### $id : $title
- **Status :** $status
- **Severity :** $severity
- **Evidence :** $evidence
- **Recommendation :** $recommendation

---

" >>"$out"/report.md
}


#Arguments arrangment
while [ $# -ne 0 ];do

	case "$1" in 

		-o)
		if [ -z "$2" ];then

			echo "No Argument Found after -o! \"use --help\""
			exit 1
		elif [ "${2:0:1}" == "-" ];then
			echo "Wrong Argument \"Enter output directory path after -o\""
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
		echo "Wrong Argument \"use --help\""
		exit 1;;
	esac
done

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

#function test
record_finding "SSH-001" "SSH Root Login Disabled" "PASS" "HIGH" "PermitRootLogin no" "No action needed"
record_finding "SSH-002" "Empty Password Login Allowed" "FAIL" "CRITICAL" "PermitEmptyPasswords yes" "Set PermitEmptyPasswords no in sshd_config"
record_finding "NET-001" "Telnet Port Open" "WARN" "HIGH" "Port 23 listening on 0.0.0.0" "Disable telnet and use SSH instead"
record_finding "USR-001" "Weak Password Policy" "FAIL" "MED" "PASS_MIN_LEN 4 in /etc/login.defs" "Set minimum password length to 12"
record_finding "SYS-001" "Kernel Version Checked" "INFO" "LOW" "Linux 6.11.2-amd64" "Keep system packages updated"

#var test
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

if (( FAIL_c > 0 || HIGH_c > 0 || CRITICAL_c > 0 ));then
	exit 2
else 
	exit 0
fi




