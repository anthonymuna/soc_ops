from django.db import connection
cursor = connection.cursor()
cursor.execute('CREATE TABLE alerts_predictiveanalysisreport (id serial PRIMARY KEY, created_at timestamp with time zone NOT NULL, analysis text NOT NULL, alerts_analyzed integer NOT NULL);')
