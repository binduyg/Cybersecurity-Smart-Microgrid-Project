
import random
import time

while True:
    solar = round(random.uniform(2, 10), 2)
    battery = round(random.uniform(20, 100), 2)
    load = round(random.uniform(1, 8), 2)

    data = {
        "solar": solar,
        "battery": battery,
        "load": load
    }

    print(data)
    time.sleep(3)
