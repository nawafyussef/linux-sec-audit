#!/bin/bash

out=reports
json=false

record_finding(){
local id="$1"
local title="$2"
local status="$3"
local severity="$4"
local evidence="$5"
local recommendation="$6"

echo "### $id : $title
- **Status :** $status
- **Severity :** $severity
- **Evidence :** $evidence
- **Recommendation :** $recommendation

---

" >>"$out"/report.md
}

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
	echo "$out created"
else
	echo "Error while creating $out Permission Denied!" >&2
	exit 1
fi
echo "# Linux Security Audit Report
$(date)

">"$out"/report.md
#echo "$json $out" var test
#record_finding "SSH-001" "login failed" "FAIL" "LOW" "no password" "set password" function test




