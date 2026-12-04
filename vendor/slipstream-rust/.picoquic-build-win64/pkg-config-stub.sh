#!/bin/sh
case "$1" in
  --version) echo "0.29.2"; exit 0 ;;
  --atleast-version=*|--exact-version=*|--max-version=*) exit 0 ;;
  *) exit 1 ;;
esac
