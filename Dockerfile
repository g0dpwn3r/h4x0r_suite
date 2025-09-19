# Gebruik een officiële Python runtime als basisimage
FROM python:3.10-slim

# Stel de werkdirectory in de container in
WORKDIR /app

# Installeer systeemafhankelijkheden die nodig zijn voor de tools
# - whatweb en git zijn nodig voor de scanners
# - wget en unzip voor het downloaden van andere tools
# - libnss3 etc. zijn nodig voor headless Chrome (voor Selenium)
RUN apt-get update && apt-get install -y \
    whatweb \
    git \
    wget \
    unzip \
    libglib2.0-0 \
    libnss3 \
    libgconf-2-4 \
    libfontconfig1 \
    && rm -rf /var/lib/apt/lists/*

# Installeer Nuclei (een externe scannertool die wordt gebruikt door enhanced_scanner.py)
RUN wget https://github.com/projectdiscovery/nuclei/releases/download/v3.2.3/nuclei_3.2.3_linux_amd64.zip -O nuclei.zip && \
    unzip nuclei.zip && \
    mv nuclei /usr/local/bin/ && \
    rm nuclei.zip

# Installeer Google Chrome voor Selenium
RUN wget https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb && \
    apt-get install -y ./google-chrome-stable_current_amd64.deb && \
    rm google-chrome-stable_current_amd64.deb

# Installeer ChromeDriver voor Selenium
RUN wget https://storage.googleapis.com/chrome-for-testing-public/124.0.6367.207/linux64/chromedriver-linux64.zip -O chromedriver.zip && \
    unzip chromedriver.zip && \
    mv chromedriver-linux64/chromedriver /usr/local/bin/ && \
    rm -r chromedriver-linux64 chromedriver.zip

# Kopieer de Python-vereisten en installeer ze
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Kopieer de rest van de applicatiecode naar de container
# Eerst de `inc` map, dan `main.py`
COPY ./inc ./inc
COPY main.py .

# Voer de main.py uit wanneer de container start
CMD ["python", "-u", "main.py"]