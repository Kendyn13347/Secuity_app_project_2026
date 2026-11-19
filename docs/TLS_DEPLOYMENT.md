# HTTPS / TLS certificates for deployment

Local development runs on plain `http://localhost`. **Every other environment must use HTTPS.** The app refuses to start with `APP_ENV=prod` unless:

- `PUBLIC_BASE_URL` starts with `https://`, and
- `COOKIE_SECURE` is true.

## Recommended setup: reverse proxy + Let's Encrypt

```
Browser --HTTPS (TLS 1.2+)--> Caddy or nginx :443 --HTTP--> uvicorn 127.0.0.1:8000
```

The proxy holds the certificate. Uvicorn listens only on localhost, so it can't be reached directly from outside.

### Option A: Caddy (simplest; gets and renews certificates automatically)

`/etc/caddy/Caddyfile`:

```
transport.example.edu {
    reverse_proxy 127.0.0.1:8000
}
```

Caddy gets a free Let's Encrypt certificate on first start and renews it before it expires. It also redirects HTTP to HTTPS by default. Requirements:

- the domain's DNS points at the server
- ports 80 and 443 are open

### Option B: nginx + certbot

```bash
sudo apt install nginx certbot python3-certbot-nginx
sudo certbot --nginx -d transport.example.edu    # obtains the cert and edits the nginx config
sudo systemctl status certbot.timer              # auto-renewal (certs last 90 days)
```

Key parts of the nginx server block:

```nginx
server {
    listen 443 ssl http2;
    server_name transport.example.edu;
    ssl_certificate     /etc/letsencrypt/live/transport.example.edu/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/transport.example.edu/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
server {                       # redirect plain HTTP to HTTPS
    listen 80;
    server_name transport.example.edu;
    return 301 https://$host$request_uri;
}
```

### Run the app behind the proxy

```bash
APP_ENV=prod uvicorn app.main:create_app --factory \
    --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips=127.0.0.1
```

`--proxy-headers` makes the app see the real client IP. Rate limiting and the audit log depend on it.

## What the app adds on top

- **HSTS:** in prod, the `Strict-Transport-Security: max-age=31536000; includeSubDomains` header tells browsers to use HTTPS only.
- **Cookies:** session cookies are `Secure` with the `__Host-` prefix, so browsers will never send them over HTTP.
- **Card data:** goes from the browser to Stripe over Stripe's own TLS. Calls from our server to Stripe also use HTTPS.

## Rules for certificates and keys

- Never commit private keys. `*.pem` and `*.key` are git-ignored.
- Keep key files readable only by the proxy user (`chmod 600`).
- Test the deployed site with https://www.ssllabs.com/ssltest/ and aim for grade A.
- For a database on another host, enable TLS on that connection too. For MySQL, add `?ssl_ca=/path/to/ca.pem` to `DATABASE_URL`.

## Local HTTPS (optional)

To test Secure cookies in Safari locally, create a trusted local certificate with [mkcert](https://github.com/FiloSottile/mkcert):

```bash
brew install mkcert && mkcert -install && mkcert localhost
uvicorn app.main:create_app --factory --ssl-keyfile localhost-key.pem --ssl-certfile localhost.pem
```
