#!/bin/bash
# File: capture_wrapper.sh
# Fungsi: Auto-restart & Logging untuk eBPF Pipeline

LOG_FILE="lateral_sense_capture.log"
SCRIPT_TARGET="flow_extractor.py" # Ganti dengan nama file ekstraktor 15 fitur Anda nanti

echo "=== Memulai LateralSense Capture Pipeline ===" | tee -a $LOG_FILE

while true; do
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Mencari PID Minikube..." | tee -a $LOG_FILE
    MINIKUBE_PID=$(docker inspect -f '{{.State.Pid}}' minikube 2>/dev/null)
    
    if [ -z "$MINIKUBE_PID" ] || [ "$MINIKUBE_PID" -eq 0 ]; then
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] [FATAL] Minikube mati atau tidak terdeteksi! Retrying dalam 10 detik..." | tee -a $LOG_FILE
        sleep 10
        continue
    fi

    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Injeksi eBPF via nsenter (PID: $MINIKUBE_PID)..." | tee -a $LOG_FILE
    
    # Eksekusi dengan nsenter, gabungkan stdout dan stderr ke log
    sudo nsenter -t $MINIKUBE_PID -n python3 $SCRIPT_TARGET 2>&1 | tee -a $LOG_FILE
    
    EXIT_CODE=${PIPESTATUS[0]}
    
    # Jika dihentikan manual dengan Ctrl+C (Exit code 130)
    if [ $EXIT_CODE -eq 130 ]; then
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] Proses dihentikan secara manual (Ctrl+C)." | tee -a $LOG_FILE
        break
    else
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] [CRASH] Skrip berhenti tidak wajar (Exit Code: $EXIT_CODE)!" | tee -a $LOG_FILE
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] Memulai ulang dalam 5 detik..." | tee -a $LOG_FILE
        sleep 5
    fi
done