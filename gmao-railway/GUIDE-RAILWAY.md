# GMAO OLEOSEN sur Railway — guide pas à pas

Version : serveur FastAPI + base PostgreSQL Railway (comptes, rôles, journal d'audit).
Avantages sur Vercel : serveur permanent (pas de démarrage à froid), fichiers jusqu'à 25 Mo, base dans le même projet.

## 1. Mettre le projet sur GitHub
1. Extraire `gmao-railway.zip` (dossier `gmao-railway/` avec `app/`, `Procfile`, `railway.json`, `requirements.txt`).
2. Créer un dépôt **privé** sur GitHub et y envoyer le contenu du dossier (la racine du dépôt doit contenir `app/` et `requirements.txt`).

## 2. Créer le projet Railway
1. https://railway.com → **New Project** → **Deploy from GitHub repo** → choisir le dépôt.
2. Dans le même projet : **+ New** → **Database** → **Add PostgreSQL**.

## 3. Variables du service GMAO (onglet Variables)
| Nom | Valeur |
|---|---|
| `GMAO_DATABASE_URL` | `${{Postgres.DATABASE_URL}}` (référence à la base ; adapter « Postgres » si le service s'appelle autrement) |
| `GMAO_COOKIE_SECURE` | `true` |

Les tables sont créées automatiquement au premier démarrage.

## 4. Adresse publique
Service GMAO → **Settings** → **Networking** → **Generate Domain** → vous obtenez `https://xxx.up.railway.app` (HTTPS inclus).

## 5. Premier démarrage
1. Ouvrir l'adresse **tout de suite** : créer le compte administrateur (sinon le premier venu le pourrait).
2. Menu Admin : créer les comptes techniciens / responsables / lecteurs.
3. Contrôle : `https://xxx.up.railway.app/api/health` → `{"status":"ok"}`.

## Mises à jour
Chaque envoi (push) sur GitHub redéploie le site ; la base n'est pas effacée.

## Sauvegardes
Railway propose des sauvegardes de volume selon le plan. Prévoir aussi un export régulier : `pg_dump "URL_PUBLIQUE_DE_LA_BASE" > sauvegarde.sql` (URL dans Postgres → Variables → `DATABASE_PUBLIC_URL`).

## À savoir
- Railway est payant après l'essai gratuit (crédit mensuel faible) ; prévoir quelques dollars par mois.
- Les données de l'usine sont hébergées dans un cloud public : à faire valider par la DSI d'OLEOSEN.
- Cette version ne reprend pas automatiquement les données de l'artefact Claude (le site démarre vide) : demander l'export/import si besoin.
