# devscan-exposed-endpoints

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

> ⚠️ **USAGE ÉTHIQUE ET LÉGAL UNIQUEMENT**  
> Cet outil est destiné exclusivement aux systèmes que vous possédez ou aux environnements avec autorisation explicite.  
> Toute utilisation non autorisée est strictement interdite.

**devscan-exposed-endpoints** est un scanner de sécurité passif en Python qui détecte les endpoints de debugging ou d'administration involontairement exposés, sans exploitation active, uniquement par requêtes HTTP inoffensives.

## 🎯 Caractéristiques

- ✅ **Détection passive** : Aucune exploitation, uniquement des requêtes HTTP GET inoffensives
- ✅ **Base de données étendue** : ~100 endpoints communs pré-configurés (Spring Boot, debug, admin, monitoring, etc.)
- ✅ **Classification des risques** : Endpoints classés par niveau de criticité (critical, high, medium, low)
- ✅ **Sortie JSON structurée** : Compatible CI/CD et intégration automatisée
- ✅ **CLI moderne** : Interface en ligne de commande intuitive avec Rich
- ✅ **Performance** : Requêtes asynchrones parallèles pour des scans rapides
- ✅ **Sécurisé** : Timeouts, pas de redirections, vérification SSL par défaut

## 📋 Prérequis

- Python 3.10 ou supérieur
- pip (gestionnaire de paquets Python)

## 🚀 Installation

### Installation depuis les sources

```bash
# Cloner le dépôt
git clone https://github.com/MedusaSH/devscan-exposed-endpoints.git
cd devscan-exposed-endpoints

# Créer un environnement virtuel (recommandé)
python -m venv venv
source venv/bin/activate  # Sur Windows: venv\Scripts\activate

# Installer les dépendances
pip install -r requirements.txt

# Installer en mode développement
pip install -e .
```

### Installation via pip (quand publié)

```bash
pip install devscan-exposed-endpoints
```

## 📖 Usage

### Scan basique

```bash
devscan scan https://example.com
```

### Scan avec sortie JSON

```bash
devscan scan https://example.com --json-output results.json
```

### Options avancées

```bash
# Personnaliser le timeout et la concurrence
devscan scan https://example.com --timeout 10 --max-concurrent 20

# Utiliser un fichier d'endpoints personnalisé
devscan scan https://example.com --endpoints-file custom-endpoints.yaml

# Désactiver la vérification SSL (non recommandé)
devscan scan https://example.com --no-ssl-verify

# Mode silencieux (sortie JSON uniquement)
devscan scan https://example.com --quiet --json-output results.json
```

### Lister les endpoints disponibles

```bash
# Lister tous les endpoints
devscan list-endpoints

# Filtrer par niveau de risque
devscan list-endpoints --risk critical

# Filtrer par catégorie
devscan list-endpoints --category spring
```

### Afficher la version

```bash
devscan --version
```

## 📊 Format de sortie JSON

Le rapport JSON généré suit cette structure :

```json
{
  "target": "https://example.com",
  "scan_timestamp": "2024-01-15T10:30:00Z",
  "detected_endpoints": [
    {
      "path": "/actuator/env",
      "url": "https://example.com/actuator/env",
      "status_code": 200,
      "risk": "critical",
      "risk_score": 4,
      "notes": "Spring Boot environment variables exposed. Endpoint accessible sans authentification.",
      "indicators": ["contains_environment", "json_response"],
      "response_time": 0.523,
      "content_type": "application/json",
      "content_length": 15234
    }
  ],
  "summary": {
    "critical": 1,
    "high": 0,
    "medium": 0,
    "low": 1,
    "total": 2
  },
  "metadata": {
    "timeout": 5.0,
    "max_concurrent": 10,
    "endpoints_scanned": 100,
    "ssl_verify": true
  }
}
```

## 🔧 Intégration CI/CD

### GitHub Actions

```yaml
name: Security Scan

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.10'
      
      - name: Install dependencies
        run: |
          pip install -r requirements.txt
          pip install -e .
      
      - name: Run security scan
        run: |
          devscan scan https://your-app.example.com --json-output scan-results.json
      
      - name: Upload results
        uses: actions/upload-artifact@v3
        with:
          name: scan-results
          path: scan-results.json
      
      - name: Check for critical issues
        run: |
          python -c "
          import json
          with open('scan-results.json') as f:
              data = json.load(f)
          if data['summary']['critical'] > 0:
              print('❌ Critical endpoints detected!')
              exit(1)
          "
```

### GitLab CI

```yaml
security_scan:
  image: python:3.10
  before_script:
    - pip install -r requirements.txt
    - pip install -e .
  script:
    - devscan scan https://your-app.example.com --json-output scan-results.json
  artifacts:
    paths:
      - scan-results.json
    expire_in: 1 week
```

### Jenkins Pipeline

```groovy
pipeline {
    agent any
    
    stages {
        stage('Security Scan') {
            steps {
                sh '''
                    pip install -r requirements.txt
                    pip install -e .
                    devscan scan https://your-app.example.com --json-output scan-results.json
                '''
                archiveArtifacts 'scan-results.json'
            }
        }
    }
}
```

## 🏗 Architecture

```
devscan/
├── cli.py                 # Interface CLI principale
├── scanner/
│   ├── endpoints.py      # Gestion de la base d'endpoints
│   ├── requester.py      # Client HTTP asynchrone
│   ├── classifier.py     # Classification des risques
│   └── report.py         # Génération de rapports JSON
├── data/
│   └── endpoints.yaml    # Base de données d'endpoints (~100)
└── tests/                # Tests unitaires pytest
```

## 🔒 Sécurité et Conformité

### Contraintes de sécurité

- ✅ **Aucune exploitation** : Seules des requêtes HTTP GET inoffensives
- ✅ **Pas de bruteforce** : Aucune tentative d'authentification
- ✅ **Pas de payloads dangereux** : Aucun payload malveillant
- ✅ **Timeouts stricts** : Limitation du temps de réponse
- ✅ **Pas de redirections** : Suivi des redirections désactivé par défaut
- ✅ **Vérification SSL** : Validation des certificats par défaut

### Politique d'usage légal

Cet outil doit être utilisé uniquement sur :

- ✅ Systèmes que vous possédez
- ✅ Environnements avec autorisation explicite écrite
- ✅ Tests de sécurité autorisés
- ✅ Pipelines CI/CD internes

**Interdictions strictes :**

- ❌ Scan de systèmes sans autorisation
- ❌ Utilisation à des fins malveillantes
- ❌ Violation de systèmes tiers
- ❌ Toute activité illégale

## 🧪 Tests

```bash
# Installer les dépendances de développement
pip install -r requirements-dev.txt

# Lancer les tests
pytest

# Avec couverture de code
pytest --cov=devscan --cov-report=html

# Tests spécifiques
pytest tests/test_requester.py
```

## 📝 Base de données d'endpoints

La base de données inclut des endpoints pour :

- **Spring Boot Actuator** : `/actuator`, `/actuator/env`, `/actuator/configprops`, etc.
- **Debug endpoints** : `/debug`, `/debug/vars`, `/debug/info`, etc.
- **Configuration** : `/env`, `/config`, `/config.json`, etc.
- **Outils d'administration** : `/phpmyadmin`, `/adminer`, `/admin`, etc.
- **Monitoring** : `/server-status`, `/metrics`, `/prometheus`, etc.
- **Documentation API** : `/swagger-ui`, `/api-docs`, `/openapi`, etc.
- **Consoles de base de données** : `/h2-console`, `/db`, etc.
- **Et bien plus...**

Vous pouvez personnaliser la base en modifiant `devscan/data/endpoints.yaml` ou en fournissant votre propre fichier avec `--endpoints-file`.

## 🐳 Docker

```dockerfile
FROM python:3.10-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN pip install -e .

ENTRYPOINT ["devscan"]
```

```bash
# Build
docker build -t devscan .

# Run
docker run --rm devscan scan https://example.com
```

## 🛣 Roadmap

- [ ] Support gRPC endpoints
- [ ] Support GraphQL dev endpoints
- [ ] Mode de scan continu (monitoring)
- [ ] Intégration avec des outils de sécurité (OWASP ZAP, Burp Suite)
- [ ] Export vers différents formats (CSV, HTML, PDF)
- [ ] Plugin système pour endpoints personnalisés
- [ ] Support de l'authentification basique pour tests autorisés
- [ ] Détection de versions de frameworks exposées
- [ ] Scan de sous-domaines
- [ ] Intégration avec des secrets managers

## 🤝 Contribution

Les contributions sont les bienvenues ! Veuillez :

1. Fork le projet
2. Créer une branche pour votre fonctionnalité (`git checkout -b feature/AmazingFeature`)
3. Commit vos changements (`git commit -m 'Add some AmazingFeature'`)
4. Push vers la branche (`git push origin feature/AmazingFeature`)
5. Ouvrir une Pull Request

### Guidelines de contribution

- Respecter le style de code (Black, Ruff)
- Ajouter des tests pour les nouvelles fonctionnalités
- Mettre à jour la documentation si nécessaire
- Respecter les principes de sécurité (pas d'exploitation)

## 📄 Licence

Ce projet est sous licence MIT. Voir le fichier `LICENSE` pour plus de détails.

## ⚠️ Avertissement

**Cet outil est fourni "tel quel", sans garantie d'aucune sorte.** Les auteurs ne sont pas responsables de l'utilisation abusive de cet outil. L'utilisateur est seul responsable de s'assurer qu'il a l'autorisation légale d'utiliser cet outil sur les systèmes ciblés.

## 📧 Contact

Pour toute question ou suggestion :

- Ouvrir une [issue](https://github.com/MedusaSH/devscan-exposed-endpoints/issues)


## 🙏 Remerciements

- [httpx](https://www.python-httpx.org/) - Client HTTP asynchrone
- [Click](https://click.palletsprojects.com/) - Framework CLI
- [Rich](https://rich.readthedocs.io/) - Terminal formatting
- [pytest](https://pytest.org/) - Framework de tests

---

**Rappelez-vous : Utilisez cet outil de manière responsable et légale. 🔒**

