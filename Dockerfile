FROM python:3.10-slim

LABEL maintainer="DevScan Team"
LABEL description="Passive security scanner for exposed endpoints"

WORKDIR /app

# Installer les dépendances système si nécessaire
RUN apt-get update && apt-get install -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Copier les fichiers de dépendances
COPY requirements.txt .

# Installer les dépendances Python
RUN pip install --no-cache-dir -r requirements.txt

# Copier le code source
COPY . .

# Installer le package
RUN pip install --no-cache-dir -e .

# Afficher la bannière éthique
RUN echo "⚠️  USAGE ÉTHIQUE ET LÉGAL UNIQUEMENT" && \
    echo "Utilisez uniquement sur des systèmes que vous possédez ou avec autorisation explicite."

# Point d'entrée
ENTRYPOINT ["devscan"]

# Commande par défaut
CMD ["--help"]

