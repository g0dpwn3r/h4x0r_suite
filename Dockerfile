# Gebruik een officiële Python runtime als basisimage
FROM python:3.10

# Stel de werkdirectory in de container in
WORKDIR /app

# Installeer systeemafhankelijkheden, inclusief de tools die nodig zijn om de Google Chrome-repository toe te voegen.
RUN apt-get update -y && \
    apt-get upgrade -y && \
    apt-get install -y \
    whatweb \
    git \
    wget \
    unzip \
    libglib2.0-0 \
    libnss3 \
    libfontconfig1 \
    apt-transport-https \
    ca-certificates \
    curl \
    gnupg \
    --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Voeg de GPG-sleutel van Google Chrome toe
RUN curl -sSL https://dl.google.com/linux/linux_signing_key.pub | gpg --dearmor -o /etc/apt/trusted.gpg.d/google-chrome.gpg

# Voeg de Google Chrome-repository toe aan APT sources
RUN echo "deb [arch=amd64] https://dl.google.com/linux/chrome/deb/ stable main" > /etc/apt/sources.list.d/google-chrome.list

# Installeer Google Chrome voor Selenium
RUN apt-get update -y && \
    apt-get install -y google-chrome-stable \
    --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Installeer ChromeDriver voor Selenium
RUN wget https://storage.googleapis.com/chrome-for-testing-public/124.0.6367.207/linux64/chromedriver-linux64.zip -O chromedriver.zip && \
    unzip chromedriver.zip && \
    mv chromedriver-linux64/chromedriver /usr/local/bin/ && \
    rm -r chromedriver-linux64 chromedriver.zip

# Kopieer de Python-vereisten en installeer ze
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Kopieer de rest van de applicatiecode naar de container
COPY inc ./inc
COPY main.py .

# Voer de main.py uit wanneer de container start
CMD ["python3", "-u", "main.py"]