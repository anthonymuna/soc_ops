sudo docker exec -i syndicate4-postgres psql -U syndicate4 -d syndicate4 -c "SELECT email, totp_secret FROM auth_app_socuser;"
