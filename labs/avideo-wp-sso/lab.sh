#!/usr/bin/env bash
# CVE-2026-145051 lab: AVideo 29.8.0 (vulnerable) + 29.9.0 (fixed) + WordPress + MariaDB.
# Tested on Kali/Debian with Docker; ports 18080-18082 must be free.
set -euo pipefail
cd "$(dirname "$0")"

HOST_IP=${HOST_IP:-$(hostname -I | awk '{print $1}')}
echo "HOST_IP=$HOST_IP" > .env.lab
echo "lab host: $HOST_IP"

docker build -f Dockerfile.avideo-php -t avideo-php:lab .
docker rm -f av-vuln av-fixed av-wp av-db >/dev/null 2>&1 || true
docker network rm avlab >/dev/null 2>&1 || true
docker network create avlab >/dev/null

docker run -d --name av-db --network avlab -e MARIADB_ROOT_PASSWORD=rootpw mariadb:11 >/dev/null
for i in $(seq 1 60); do
  docker exec av-db mariadb-admin ping -h127.0.0.1 -uroot -prootpw --silent >/dev/null 2>&1 && break
  sleep 1
done
docker exec av-db mariadb -h127.0.0.1 -uroot -prootpw -e "
CREATE DATABASE avideo CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE DATABASE avideo_fixed CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE DATABASE wordpress CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'avideo'@'%' IDENTIFIED BY 'avideopw';
GRANT ALL ON avideo.* TO 'avideo'@'%';
GRANT ALL ON avideo_fixed.* TO 'avideo'@'%';
CREATE USER 'wp'@'%' IDENTIFIED BY 'wppw';
GRANT ALL ON wordpress.* TO 'wp'@'%';"

printf '%s\n' 'WORDPRESS_DB_HOST=av-db' 'WORDPRESS_DB_USER=wp' 'WORDPRESS_DB_PASSWORD=wppw' 'WORDPRESS_DB_NAME=wordpress' > wp.env

docker run -d --name av-wp --network avlab -p 18080:80 \
  -e WORDPRESS_DB_HOST=av-db -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=wppw \
  -e WORDPRESS_DB_NAME=wordpress \
  -e WORDPRESS_CONFIG_EXTRA="define('WP_ENVIRONMENT_TYPE','local');" \
  wordpress:php8.2-apache >/dev/null
for i in $(seq 1 90); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://$HOST_IP:18080/" || true)
  { [ "$code" = "200" ] || [ "$code" = "302" ]; } && break
  sleep 2
done

wpcli() {
  docker run --rm --network avlab --volumes-from av-wp --env-file "$PWD/wp.env" \
    wordpress:cli-php8.2 wp "$@" --allow-root
}

wpcli core install --url="http://$HOST_IP:18080" --title=WPLab \
  --admin_user=wpadmin --admin_password=WpAdminPass123 \
  --admin_email=wpadmin@lab.local --skip-email
wpcli user create admin admin@lab.local --user_pass=WpPass123 --role=subscriber
wpcli user application-password create admin pilot --porcelain
wpcli eval "\$u=get_user_by('login','admin'); \$apps=get_user_meta(\$u->ID,'_application_passwords',true); foreach(\$apps as &\$a){if(\$a['name']==='pilot'){\$a['password']=wp_hash_password('OSC2W7VSb0QsAkprIgGyajOS');}} update_user_meta(\$u->ID,'_application_passwords',\$apps);"
curl -s -u admin:OSC2W7VSb0QsAkprIgGyajOS "http://$HOST_IP:18080/wp-json/wp/v2/users/me" | head -c 80; echo

sed "s|__HOST__|$HOST_IP|g" seed_plugin.sql > /tmp/avideo-seed.sql

start_avideo() {
  name=$1; port=$2; dir=$3; db=$4
  test -f "AVideo-$dir.tar.gz" || curl -sL -o "AVideo-$dir.tar.gz" "https://codeload.github.com/WWBN/AVideo/tar.gz/refs/tags/v$dir"
  tar xzf "AVideo-$dir.tar.gz"
  docker run -d --name "$name" --network avlab -p "$port:80" --entrypoint /bin/sh \
    -v "$PWD/AVideo-$dir:/var/www/html" -v "$PWD:/lab:ro" \
    avideo-php:lab -c 'exec apache2-foreground' >/dev/null
  docker exec "$name" php /lab/install_avideo.php "http://$HOST_IP:$port/" \
    av-db avideo avideopw "$db" admin@lab.local AdminLocalPass123
  chmod 644 "$PWD/AVideo-$dir/videos/configuration.php"
  chmod -R 777 "$PWD/AVideo-$dir/videos"
  docker exec -i av-db mariadb -h127.0.0.1 -uavideo -pavideopw "$db" < /tmp/avideo-seed.sql
}

start_avideo av-vuln 18081 29.8.0 avideo
start_avideo av-fixed 18082 29.9.0 avideo_fixed

echo
echo "vuln  http://$HOST_IP:18081/"
echo "fixed http://$HOST_IP:18082/"
echo "attack: ./attack.sh"
echo "        ./attack.sh http://$HOST_IP:18082"
