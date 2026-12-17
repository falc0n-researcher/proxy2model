# Labs

Local test apps for proxy2model. Bind them to localhost only.

```bash
docker run --rm -d -p 127.0.0.1:8081:80    vulnerables/web-dvwa      # open /setup.php, create the database
docker run --rm -d -p 127.0.0.1:3000:3000  bkimminich/juice-shop
docker run --rm -d -p 127.0.0.1:8082:80    citizenstig/nowasp       # Mutillidae
docker run --rm -d -p 127.0.0.1:8083:8080  webgoat/webgoat
(cd labs/react-shop && npm install && npm start)                     # http://127.0.0.1:3100

proxy2model crawl http://127.0.0.1:8081/ -w dvwa --role anon --yes
DVWA_USER=admin DVWA_PASS=password proxy2model crawl http://127.0.0.1:8081/ -w dvwa \
  --role admin --yes --journey samples/journeys/dvwa-login.json
```

Mutillidae (`citizenstig/nowasp`) and WebGoat (`webgoat/webgoat`) also have journeys in `samples/journeys/`.
The React shop users are `alice@shop.test` / `Passw0rd!` (user) and `root@shop.test` / `Adm1nPass!` (admin).
Its true API table is in `server.js`, so a crawl can be scored against it.

The [proxy2model-research-models](https://github.com/falc0n-researcher/proxy2model-research-models) repo crawls the
React shop, DVWA, Mutillidae and WebGoat at these ports (`scripts/crawl_labs.sh`) and publishes the models.
`server.js` listens on all interfaces; to keep it on localhost, run it in a container:
`docker run --rm -d -p 127.0.0.1:3100:3100 -v "$PWD/labs/react-shop:/src:ro" node:20-alpine sh -c "cp -r /src /app && cd /app && npm install && npm start"`.
