import time
from datetime import datetime
import cv2
import bcrypt
from flask import Flask, render_template, Response, jsonify, request
from ultralytics import YOLO
from pymongo import MongoClient

app = Flask(__name__)

# Load YOLOv11 Nano model (lightweight for >=15 FPS real-time performance)
model = YOLO("yolo11n.pt")

# Threat classes to monitor
THREAT_CLASSES = {"person", "knife", "scissors", "car", "backpack"}
CONFIDENCE_THRESHOLD = 0.50

# MongoDB Connection (with graceful fallback if MongoDB is offline during demo)
try:
    client = MongoClient("mongodb://localhost:27017/", serverSelectionTimeoutMS=2000)
    client.server_info()
    db = client["surveillance_db"]
    alerts_collection = db["threat_logs"]
    MONGO_CONNECTED = True
except Exception:
    MONGO_CONNECTED = False
    in_memory_logs = []

# Cooldown tracker to avoid spamming duplicate alerts every millisecond
last_alert_time = {}
ALERT_COOLDOWN_SEC = 2.0


def hash_password(plain_password: str) -> bytes:
    """Secure password hashing using Bcrypt."""
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt())


def log_threat_event(camera_id: str, label: str, confidence: float):
    """Logs detected threat to MongoDB in <500ms."""
    now = time.time()
    key = f"{camera_id}_{label}"
    if now - last_alert_time.get(key, 0) < ALERT_COOLDOWN_SEC:
        return

    last_alert_time[key] = now
    event_doc = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "camera_id": camera_id,
        "threat_class": label,
        "confidence": round(confidence * 100, 2),
        "status": "ALERT_TRIGGERED"
    }

    if MONGO_CONNECTED:
        alerts_collection.insert_one(event_doc)
    else:
        in_memory_logs.insert(0, event_doc)
        if len(in_memory_logs) > 50:
            in_memory_logs.pop()


def discover_cameras(max_ports: int = 3):
    """Dynamically checks available local camera indices."""
    available = []
    for index in range(max_ports):
        cap = cv2.VideoCapture(index)
        if cap.isOpened():
            available.append(index)
            cap.release()
    return available if available else [0]


def generate_frames(camera_index: int):
    """Captures video frames, runs YOLOv11 inference, and yields MJPEG stream."""
    cap = cv2.VideoCapture(camera_index)
    camera_label = f"CAM-0{camera_index + 1}"

    while True:
        start_time = time.time()
        success, frame = cap.read()
        if not success:
            break

        # Run YOLOv11 Object Detection
        results = model(frame, verbose=False)

        for r in results:
            for box in r.boxes:
                conf = float(box.conf[0])
                cls_id = int(box.cls[0])
                label = model.names[cls_id]

                if label in THREAT_CLASSES and conf >= CONFIDENCE_THRESHOLD:
                    x1, y1, x2, y2 = map(int, box.xyxy[0])
                    color = (0, 0, 255) if label in {"knife", "scissors"} else (0, 165, 255)

                    # Draw Bounding Box & Label
                    cv2.rectangle(frame, (x1, y1), (x2, y2), color, 2)
                    cv2.putText(
                        frame,
                        f"{label.upper()} {conf:.2f}",
                        (x1, max(y1 - 10, 20)),
                        cv2.FONT_HERSHEY_SIMPLEX,
                        0.6,
                        color,
                        2
                    )
                    log_threat_event(camera_label, label, conf)

        # Calculate and overlay real-time FPS
        fps = 1.0 / max(time.time() - start_time, 1e-5)
        cv2.putText(
            frame,
            f"{camera_label} | FPS: {fps:.1f}",
            (15, 30),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.7,
            (0, 255, 0),
            2
        )

        ret, buffer = cv2.imencode(".jpg", frame)
        frame_bytes = buffer.tobytes()
        yield (b"--frame\r\n"
               b"Content-Type: image/jpeg\r\n\r\n" + frame_bytes + b"\r\n")


@app.route("/")
def index():
    cameras = discover_cameras()
    return render_template("index.html", cameras=cameras, mongo_status=MONGO_CONNECTED)


@app.route("/video_feed/<int:cam_id>")
def video_feed(cam_id):
    return Response(
        generate_frames(cam_id),
        mimetype="multipart/x-mixed-replace; boundary=frame"
    )


@app.route("/api/logs")
def get_logs():
    if MONGO_CONNECTED:
        logs = list(alerts_collection.find({}, {"_id": 0}).sort("timestamp", -1).limit(15))
    else:
        logs = in_memory_logs[:15]
    return jsonify(logs)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
