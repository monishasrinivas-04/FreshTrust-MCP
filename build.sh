#!/usr/bin/env bash
set -e

apt-get update
apt-get install -y git

git --version
pip install -r requirements.txt