#!/system/bin/sh
# Runs at root time in the background.
echo "mochi-hello service uid=$(id -u) file=$(cat /system/etc/mochi-hello.txt | head -1)" >> /data/local/tmp/mochi-hello.log
