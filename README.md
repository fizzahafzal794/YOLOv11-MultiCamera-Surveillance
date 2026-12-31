# YOLOv11-MultiCamera-Surveillance
Real-time multi-camera security surveillance web application built with YOLOv11, OpenCV, Python Flask, and MongoDB featuring dynamic camera discovery, >=15 FPS MJPEG streaming, and sub-2-second threat alerts.
# 🛡️ AI-Based Autonomous Surveillance for Real-Time Security Alert

**Awarded 3rd Position — Final Year Project Exhibition (Department of Computer Science, GCUF)**

A three-tier, real-time multi-camera surveillance web application integrating **YOLOv11**, **OpenCV**, **Python Flask**, and **MongoDB**. Designed for low-cost, ethical, and trustworthy automated security monitoring.

## 🌟 Key Engineering Highlights
- **Multi-Camera MJPEG Streaming:** Dynamic network/local camera discovery supporting live concurrent streams at **≥15 FPS per stream** with real-time bounding-box object detection.
- **Configurable Threat-Class Alerts:** Detects high-priority threat classes (`person`, `knife`, `scissors`, `car`, `backpack`) and triggers visual/audio alerts in **under 2 seconds**.
- **High-Speed Activity Logging:** Stores structured detection metadata and timestamps in **MongoDB** at **under 500 ms latency**.
- **Security & Access Control:** Implements **Bcrypt** password hashing for user authentication and a responsive monitoring dashboard built with **HTML5, CSS3, Bootstrap 5, and JavaScript**.

## 🏗️ System Architecture
1. **Inference Layer (`YOLOv11` + `OpenCV`):** Captures video frames, runs lightweight object detection, and annotates bounding boxes with confidence scores.
2. **Application Layer (`Python Flask`):** Manages multi-threaded MJPEG video feeds, alert thresholds, and REST API endpoints for live logs.
3. **Database Layer (`MongoDB`):** Persists threat events, camera IDs, and confidence metrics asynchronously to prevent frame drops.

## 🚀 How to Run Locally
1. **Clone the repository:**
   ```bash
   git clone https://github.com
   cd YOLOv11-MultiCamera-Surveillance
   ```
2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
3. **Start MongoDB** (ensure local MongoDB service is running on `mongodb://localhost:27017/`).
4. **Run the Flask server:**
   ```bash
   python app.py
   ```
5. Open your browser and navigate to `http://127.0.0.1:5000`.
