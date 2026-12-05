# Cakes Art Betty — déploiement sur EC2 (derrière nginx)

Application Flask (vitrine + espace client) servie par **gunicorn**, avec **nginx** en reverse proxy.

```
Internet → nginx (port 80/443) → gunicorn (127.0.0.1:8000) → SQLite
```

## Sécurité intégrée (à citer dans le mémoire)
- Mots de passe **hachés** (scrypt) — jamais en clair.
- **CSRF** sur tous les formulaires (jeton par session).
- Requêtes SQL **paramétrées** (pas d'injection).
- Cookies **HttpOnly + SameSite** ; **Secure** activable avec HTTPS.
- **En-têtes de sécurité** : CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy.
- **Contrôle d'accès** : chaque client ne voit que ses propres commandes.
- L'application **n'écoute qu'en local** (127.0.0.1) : elle n'est jamais exposée directement.

---

## 1. Récupérer le projet sur l'instance

Deux méthodes — voir le message d'accompagnement. Le projet doit se retrouver dans `/opt/cakesartbetty`.

```bash
sudo mkdir -p /opt/cakesartbetty
sudo chown ec2-user:ec2-user /opt/cakesartbetty
# ... puis y placer les fichiers (git clone ou décompression)
```

## 2. Environnement Python + dépendances

```bash
cd /opt/cakesartbetty
sudo dnf install -y python3-pip
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

## 3. Service systemd (lance l'app et la relance si elle tombe)

```bash
# Générer une vraie clé secrète :
python3 -c "import secrets;print(secrets.token_hex(32))"
# Coller cette valeur dans deploy/cakesartbetty.service (SECRET_KEY=...)

sudo cp deploy/cakesartbetty.service /etc/systemd/system/cakesartbetty.service
sudo systemctl daemon-reload
sudo systemctl enable --now cakesartbetty
systemctl status cakesartbetty --no-pager      # doit être "active (running)"
```

## 4. nginx en reverse proxy

```bash
# nginx est déjà installé ; on remplace la page de test par le proxy
sudo rm -f /etc/nginx/conf.d/*.conf 2>/dev/null
sudo cp deploy/nginx-cakesartbetty.conf /etc/nginx/conf.d/cakesartbetty.conf
# désactiver le serveur par défaut si présent dans nginx.conf (bloc server listen 80)
sudo nginx -t && sudo systemctl reload nginx
```

## 5. Vérifier

Ouvrir `http://<IP-publique>` → la vitrine Cakes Art Betty s'affiche.
Tester `/inscription`, `/connexion`, puis `/mes-commandes`.

---

## Mettre à jour le code plus tard
```bash
cd /opt/cakesartbetty && git pull        # (si déployé via git)
sudo systemctl restart cakesartbetty
```

## Après activation du HTTPS (scénario S2)
Dans `deploy/cakesartbetty.service`, passer `COOKIE_SECURE=1`, puis :
```bash
sudo systemctl daemon-reload && sudo systemctl restart cakesartbetty
```
