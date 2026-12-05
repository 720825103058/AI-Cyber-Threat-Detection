
import urllib.request
import urllib.error
import time

URL = "http://127.0.0.1:5000/"

print("Starting Excessive Request Test...")

for i in range(65):

    try:
        request = urllib.request.Request(
            URL,
            headers={"User-Agent": "CyberSecurity-Test"}
        )

        with urllib.request.urlopen(request, timeout=5) as response:
            print("Request", i + 1, "Status:", response.status)

    except urllib.error.URLError as error:
        print("Request failed:", error)

    time.sleep(0.2)

print("Request testing completed!")
