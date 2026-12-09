/*
 * Group 1 - Security & Surveillance
 * ESP32 + PIR motion sensor + door/window contact -> AWS IoT Core (MQTT over TLS)
 *
 * Wokwi libraries needed: PubSubClient  (see libraries.txt)
 * Certificates go in secrets.h
 */
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <time.h>
#include "secrets.h"

// ---------- Pins ----------
#define PIR_PIN     27   // PIR sensor OUT
#define DOOR_PIN    26   // Door/window contact (slide switch). LOW = closed, HIGH = open
#define ALARM_LED   25   // Red LED = local alarm indicator
#define BUZZER_PIN  33   // optional buzzer

// ---------- Wi-Fi (Wokwi virtual network) ----------
const char* WIFI_SSID = "Wokwi-GUEST";
const char* WIFI_PASS = "";

// ---------- MQTT ----------
const char* TOPIC_INTRUSION = "home/security/intrusion";
const char* TOPIC_STATUS    = "home/security/status";
const char* DEVICE_ID       = "esp32-security-01";

WiFiClientSecure net;
PubSubClient mqtt(net);

unsigned long lastIntrusionMs = 0;
unsigned long lastStatusMs    = 0;
const unsigned long INTRUSION_COOLDOWN = 10000;  // avoid spamming alerts (10 s)
const unsigned long STATUS_INTERVAL    = 30000;  // heartbeat every 30 s

bool lastDoorOpen = false;

// ---------- Helpers ----------
void connectWiFi() {
  Serial.print("Connecting to Wi-Fi");
  WiFi.begin(WIFI_SSID, WIFI_PASS, 6);
  while (WiFi.status() != WL_CONNECTED) {
    delay(300);
    Serial.print(".");
  }
  Serial.println("\nWi-Fi connected, IP: " + WiFi.localIP().toString());
}

void syncTime() {
  // TLS certificate validation needs a correct clock
  configTime(0, 0, "pool.ntp.org", "time.nist.gov");
  Serial.print("Syncing time");
  time_t now = time(nullptr);
  while (now < 1700000000) {
    delay(300);
    Serial.print(".");
    now = time(nullptr);
  }
  Serial.println("\nTime synced: " + String((long)now));
}

void connectMQTT() {
  while (!mqtt.connected()) {
    Serial.print("Connecting to AWS IoT Core...");
    if (mqtt.connect(DEVICE_ID)) {
      Serial.println("connected");
    } else {
      Serial.printf("failed, rc=%d. Retry in 5 s\n", mqtt.state());
      delay(5000);
    }
  }
}

void publishIntrusion(const char* source) {
  char payload[200];
  snprintf(payload, sizeof(payload),
           "{\"intrusion\":true,\"source\":\"%s\",\"device\":\"%s\",\"timestamp\":%ld}",
           source, DEVICE_ID, (long)time(nullptr));
  bool ok = mqtt.publish(TOPIC_INTRUSION, payload);
  Serial.printf("[ALERT] %s -> %s\n", payload, ok ? "sent" : "FAILED");
}

void publishStatus(bool motion, bool doorOpen) {
  char payload[220];
  snprintf(payload, sizeof(payload),
           "{\"intrusion\":false,\"motion\":%s,\"door_open\":%s,\"device\":\"%s\",\"timestamp\":%ld}",
           motion ? "true" : "false", doorOpen ? "true" : "false",
           DEVICE_ID, (long)time(nullptr));
  mqtt.publish(TOPIC_STATUS, payload);
  Serial.printf("[STATUS] %s\n", payload);
}

void setup() {
  Serial.begin(115200);
  pinMode(PIR_PIN, INPUT);
  pinMode(DOOR_PIN, INPUT_PULLUP);
  pinMode(ALARM_LED, OUTPUT);
  pinMode(BUZZER_PIN, OUTPUT);

  connectWiFi();
  syncTime();

  net.setCACert(AWS_ROOT_CA);
  net.setCertificate(DEVICE_CERT);
  net.setPrivateKey(DEVICE_PRIVATE_KEY);

  mqtt.setServer(AWS_IOT_ENDPOINT, 8883);
  mqtt.setBufferSize(512);
  connectMQTT();
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) connectWiFi();
  if (!mqtt.connected()) connectMQTT();
  mqtt.loop();

  unsigned long now = millis();
  bool motion   = digitalRead(PIR_PIN) == HIGH;
  bool doorOpen = digitalRead(DOOR_PIN) == HIGH;   // switch ON = door opened

  bool triggered = false;
  const char* source = "";

  if (motion) { triggered = true; source = "pir"; }
  // door opening event (transition closed -> open)
  if (doorOpen && !lastDoorOpen) { triggered = true; source = "door"; }
  lastDoorOpen = doorOpen;

  if (triggered && (now - lastIntrusionMs > INTRUSION_COOLDOWN)) {
    lastIntrusionMs = now;
    digitalWrite(ALARM_LED, HIGH);
    digitalWrite(BUZZER_PIN, HIGH);
    publishIntrusion(source);
    delay(500);
    digitalWrite(BUZZER_PIN, LOW);
  }

  // switch local alarm LED off once everything is calm
  if (!motion && !doorOpen) digitalWrite(ALARM_LED, LOW);

  if (now - lastStatusMs > STATUS_INTERVAL) {
    lastStatusMs = now;
    publishStatus(motion, doorOpen);
  }
  delay(100);
}
