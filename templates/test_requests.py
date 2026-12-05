
import urllib.request
import urllib.error
import time

url = "http://127.0.0.1:5000/login"

print("Starting Excessive Request Test...")

for i in range(65):
    try:
        urllib.request.urlopen(url, timeout=5)
    except urllib.error.HTTPError:
        pass
    except Exception as e:
        print("Error:", e)
        break

    print(f"Request {i + 1} sent")

print("Excessive Request Test Completed!")
