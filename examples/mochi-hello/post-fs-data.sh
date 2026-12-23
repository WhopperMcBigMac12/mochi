#!/system/bin/sh
# Runs at root time, after the overlay is up.
echo "mochi-hello post-fs-data uid=$(id -u)" >> /data/local/tmp/mochi-hello.log
