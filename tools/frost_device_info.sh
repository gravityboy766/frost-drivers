#!/system/bin/sh
OUT=/sdcard/frost_device_info.txt
CFG=/sdcard/frost_device_config.txt
if ! ( : > "$OUT" ) 2>/dev/null; then OUT=./frost_device_info.txt; fi
if ! ( : > "$CFG" ) 2>/dev/null; then CFG=./frost_device_config.txt; fi

gp() { getprop "$1" 2>/dev/null; }
have() { command -v "$1" >/dev/null 2>&1; }

emit() {
echo "============================================================"
echo "   F R O S T   D E V I C E   R E P O R T"
echo "   Telegram @FrostKernel"
echo "============================================================"
echo "Generated    : $(date 2>/dev/null)"
echo "Running as   : uid $(id -u 2>/dev/null) ($([ \"$(id -u 2>/dev/null)\" = 0 ] && echo ROOT || echo NON-ROOT -- rerun with: su -c 'sh $0'))"
echo

echo "[ IDENTITY ]"
echo "Brand        : $(gp ro.product.brand) / $(gp ro.product.manufacturer)"
echo "Model        : $(gp ro.product.model)"
echo "Device       : $(gp ro.product.device) ($(gp ro.product.name))"
echo "Marketname   : $(gp ro.product.marketname)$(gp ro.vendor.oplus.market.name)$(gp ro.config.marketing_name)"
echo "Platform     : $(gp ro.board.platform) / $(gp ro.hardware)"
echo "SoC          : $(gp ro.soc.manufacturer) $(gp ro.soc.model)"
echo

echo "[ ANDROID / ROM ]"
echo "Android ver  : $(gp ro.build.version.release) (SDK $(gp ro.build.version.sdk))"
echo "Build ID     : $(gp ro.build.id)"
echo "Display ID   : $(gp ro.build.display.id)"
echo "ROM/Incr     : $(gp ro.build.version.incremental)"
echo "ROM name     : $(gp ro.build.flavor)$(gp ro.lineage.version)$(gp org.pixelexperience.version)$(gp ro.aospa.version)"
echo "Fingerprint  : $(gp ro.build.fingerprint)"
echo "Vendor FP    : $(gp ro.vendor.build.fingerprint)"
echo "Sec patch    : $(gp ro.build.version.security_patch)"
echo "Build date   : $(gp ro.build.date)"
echo "Bootloader   : $(gp ro.bootloader) ; boot slot $(gp ro.boot.slot_suffix)"
echo

echo "[ KERNEL ]"
echo "uname -r     : $(uname -r)"
echo "uname -m     : $(uname -m)"
echo "uname -a     : $(uname -a)"
echo "/proc/version:"
cat /proc/version 2>/dev/null
echo "Page size    : $(getconf PAGESIZE 2>/dev/null) bytes"
echo

REL=$(uname -r)
ANDROIDN=$(echo "$REL" | grep -oE 'android[0-9]+' | head -1 | sed 's/android//')
ABID=$(echo "$REL" | grep -oE 'ab[0-9]+' | head -1 | sed 's/^ab//')
SERIES=$(echo "$REL" | grep -oE '^[0-9]+\.[0-9]+' | head -1)
PG=$(getconf PAGESIZE 2>/dev/null)
if [ -n "$ANDROIDN" ] && [ -n "$SERIES" ]; then KMI="android${ANDROIDN}-${SERIES}"; else KMI=""; fi
echo "[ FROST MATCH KEYS ]"
echo "Kernel series: $SERIES"
echo "Android KMI  : ${ANDROIDN:-<none>}"
echo "KMI name     : ${KMI:-<NONE -- custom/non-GKI kernel>}"
echo "GKI build id : ${ABID:-<NONE in release string -- needs config build>}"
echo "Page size    : ${PG:-?}"
if [ -n "$ABID" ] && [ -n "$KMI" ]; then
  echo "Verdict      : PURE GKI -- Frost can pin exact build id ab$ABID ($KMI)"
elif [ -n "$KMI" ]; then
  echo "Verdict      : GKI KMI, no build id -> Frost uses KMI symvers for $KMI"
else
  echo "Verdict      : CUSTOM/NON-GKI -> Frost must build against the config.gz below"
fi
echo

echo "[ SECURITY / HARDENING ]"
echo "SELinux      : $(getenforce 2>/dev/null)"
echo "BTF vmlinux  : $([ -e /sys/kernel/btf/vmlinux ] && echo PRESENT || echo absent)"
echo "KernelSU     : $([ -d /data/adb/ksu ] && echo yes || { have ksud && echo yes || echo no; })"
echo "APatch       : $([ -d /data/adb/ap ] && echo yes || echo no)"
echo "Magisk       : $(magisk -V 2>/dev/null || echo no)"
echo

echo "[ VERMAGIC (from a vendor module) ]"
KO=$(ls -1 /vendor/lib/modules/*.ko 2>/dev/null | head -1)
[ -z "$KO" ] && KO=$(ls -1 /vendor_dlkm/lib/modules/*.ko 2>/dev/null | head -1)
[ -z "$KO" ] && KO=$(ls -1 /system/lib/modules/*.ko 2>/dev/null | head -1)
if [ -n "$KO" ]; then
  echo "Module       : $KO"
  if have strings; then
    strings "$KO" 2>/dev/null | grep -iE 'vermagic' | head -1
  else
    tr -c '[:print:]' '\n' < "$KO" 2>/dev/null | grep -iE 'vermagic=' | head -1
  fi
else
  echo "No vendor .ko found to read vermagic."
fi
echo

echo "[ KERNEL CONFIG (/proc/config.gz) ]"
if [ -r /proc/config.gz ]; then
  if have zcat; then zcat /proc/config.gz > "$CFG" 2>/dev/null
  elif have gunzip; then gunzip -c /proc/config.gz > "$CFG" 2>/dev/null
  elif have toybox; then toybox zcat /proc/config.gz > "$CFG" 2>/dev/null
  fi
  if [ -s "$CFG" ]; then
    echo "Full config saved: $CFG  (SEND THIS FILE TOO)"
    grep -E '^CONFIG_(MODVERSIONS|MODULE_SIG|MODULE_SIG_FORCE|MODULE_SIG_PROTECT|MODULE_SIG_ALL|CFI_CLANG|CFI|CFI_PERMISSIVE|SHADOW_CALL_STACK|LTO_CLANG|LTO_CLANG_THIN|LTO_CLANG_FULL|LTO_NONE|KPROBES|HAVE_HW_BREAKPOINT|HW_BREAKPOINT|PERF_EVENTS|ARM64_4K_PAGES|ARM64_16K_PAGES|RANDOMIZE_BASE|TRIM_UNUSED_KSYMS|UNUSED_SYMBOLS|LOCALVERSION|ARM64_LSE_ATOMICS|HARDENED_USERCOPY|ARM64_PTR_AUTH|ARM64_BTI_KERNEL)=' "$CFG" 2>/dev/null
    echo "Config lines : $(wc -l < "$CFG" 2>/dev/null)"
  else
    echo "config.gz present but could not decompress (no zcat/gunzip on this device)."
  fi
else
  echo "/proc/config.gz not available (CONFIG_IKCONFIG off in this kernel)."
fi
echo

echo "[ CMDLINE ]"
cat /proc/cmdline 2>/dev/null
echo
echo

echo "[ LOADED MODULES (top 25) ]"
head -25 /proc/modules 2>/dev/null
echo
echo "============================================================"
echo " SEND TO FROST:  $OUT"
[ -s "$CFG" ] && echo " AND ALSO     :  $CFG"
echo "============================================================"
}

emit 2>&1 | tee "$OUT"
