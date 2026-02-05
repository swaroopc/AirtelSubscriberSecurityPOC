FROM mitmproxy/mitmproxy:10.1.5

# Install kafka-python for publishing events
RUN pip install --no-cache-dir kafka-python==2.0.2

# Copy the APK detector addon
COPY apk_detector.py /home/mitmproxy/apk_detector.py

# Expose proxy port and web interface
EXPOSE 8080 8081

# Run mitmproxy with the addon
# - Listen on all interfaces
# - Enable web interface on port 8081
# - Load the APK detector addon
CMD ["mitmdump", "--listen-host", "0.0.0.0", "--listen-port", "8080", "--set", "web_open_browser=false", "-s", "/home/mitmproxy/apk_detector.py"]
