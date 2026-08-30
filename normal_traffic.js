import http from 'k6/http';
import { sleep } from 'k6';

export const options = {
    // Skenario bertahap agar trafik terlihat natural
    stages: [
        { duration: '2m', target: 20 },  // Pemanasan: Naik bertahap ke 20 Virtual Users (VU)
        { duration: '30m', target: 20 }, // Puncak: Tahan di 20 VU selama 30 menit
        { duration: '2m', target: 0 },   // Pendinginan: Turun ke 0 VU
    ],
};

export default function () {
    // URL target akan diambil dari variabel environment (MINIKUBE_IP)
    const targetUrl = __ENV.TARGET_URL || 'http://127.0.0.1:30080';
    
    http.get(targetUrl);
    
    // Memberikan jeda acak antara 0.5 hingga 2.5 detik setiap selesai request
    // Ini krusial agar nilai 'mean_inter_arrival_time_ms' di dataset bervariasi
    sleep(Math.random() * 2 + 0.5); 
}
