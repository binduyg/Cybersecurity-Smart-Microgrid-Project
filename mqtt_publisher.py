import paho.mqtt.client as mqtt
import json
import random
import time

client = mqtt.Client(
    mqtt.CallbackAPIVersion.VERSION2,
    client_id="MicrogridSimulator"
)

client.connect("localhost", 1883, 60)
client.loop_start()

while True:
    data = {
        "solar": round(random.uniform(2, 10), 2),
        "battery": round(random.uniform(20, 100), 2),
        "load": round(random.uniform(1, 8), 2)
    }

    client.publish("microgrid/data", json.dumps(data))
    print("Published:", data)

    time.sleep(3)