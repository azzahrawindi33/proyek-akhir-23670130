FROM php:8.3-apache
RUN docker-php-ext-install pdo_mysql
RUN a2enmod rewrite \
 && sed -ri 's!AllowOverride None!AllowOverride All!g' /etc/apache2/apache2.conf
RUN echo "date.timezone=Asia/Jakarta" > /usr/local/etc/php/conf.d/zona-waktu.ini
COPY server/ /var/www/html/
COPY docs/ /var/www/docs/
EXPOSE 80
