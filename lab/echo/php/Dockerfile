FROM php:8.3-apache

RUN sed -i 's/Listen 80/Listen 8080/' /etc/apache2/ports.conf \
    && sed -i 's/<VirtualHost \*:80>/<VirtualHost *:8080>/' /etc/apache2/sites-available/000-default.conf \
    && printf '\n<Directory /var/www/html>\n    FallbackResource /index.php\n</Directory>\n' >> /etc/apache2/sites-available/000-default.conf

COPY index.php /var/www/html/index.php

RUN php -r "foreach(['TIS-620'=>'a','WINDOWS-874'=>'a','SHIFT_JIS'=>'a','UTF-16LE'=>\"a\\x00\",'UTF-16BE'=>\"\\x00a\"] as \$c=>\$in){ if(@iconv(\$c,'UTF-8',\$in)!=='a'){ fwrite(STDERR, 'Missing iconv: '.\$c.PHP_EOL); exit(1); } }"

EXPOSE 8080
