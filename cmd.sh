sudo docker exec -i ngao_soc-postgres psql -U ngao_soc -d ngao_soc -c "SELECT email, totp_secret FROM auth_app_socuser;"

