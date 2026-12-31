#!/bin/sh
# Installed once; exec never races a test rewriting the executable.
case "$1" in
  version) echo 'sing-box version 1.14.12' ;;
  check) test "${0##*/}" = "accept" ;;
  *) exit 1 ;;
esac
