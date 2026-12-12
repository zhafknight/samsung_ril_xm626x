#!/bin/sh
# Test a build on a rooted GT-N7000 without writing /system or /vendor:
# bind-mount it over the stock blob and restart rild. A reboot restores stock.
#   tools/n7000_bind_test.sh build-android/libsec-ril.so   # test reconstruction
#   tools/n7000_bind_test.sh stock                         # back to stock (hot restart; stock prefers a reboot)
set -e
adb shell 'stop vendor.ril-daemon; sleep 1; while grep -q " /system/vendor/lib/libsec-ril.so" /proc/mounts; do umount /system/vendor/lib/libsec-ril.so || umount -l /system/vendor/lib/libsec-ril.so; done; rm -f /data/local/tmp/libsec-ril.recon*.so'
if [ "$1" != stock ]; then
  name=/data/local/tmp/libsec-ril.recon.$(date +%s).so
  adb push "$1" $name >/dev/null
  adb shell "chmod 644 $name; chcon u:object_r:vendor_file:s0 $name; mount -o bind $name /system/vendor/lib/libsec-ril.so"
fi
adb shell 'sha256sum /system/vendor/lib/libsec-ril.so; logcat -b all -c; start vendor.ril-daemon'
