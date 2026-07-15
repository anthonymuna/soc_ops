def get_site_for_ip(ip: str):
    from .models import Site

    for site in Site.objects.filter(is_active=True):
        if site.matches_ip(ip):
            return site
    return None
