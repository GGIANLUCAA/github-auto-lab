# Verifica dei canali per negozi online
30 dicembre 2026 · Solo lettura · 0 invii

Dal [database BacklinkFlow](https://github.com/imsankz/backlinkflow/blob/main/data/directories.yaml) sono emerse 32 righe nelle sezioni coupon e coupon_sites. Dopo 15 duplicati e 2 directory software restano 15 candidati. Sei hanno un flag automatico. Nessun permesso di invio automatico verificato.

## Da Android
Apri le pagine solo per consultazione. Prima di proporre un'offerta servono condizioni reali e approvate, scadenza, paesi ammessi e verifica del prezzo finale. Nessuna garanzia di accettazione.

- [CouponUpto](https://www.couponupto.com/submit-coupon) · gratuito con verifica email.
- [PennyCanny](https://pennycanny.com/submit-coupon) · gratuito con revisione.
- [CouponFollow](https://couponfollow.com/submit-code) · gratuito, manuale.
- [CouponsVilla](https://couponsvilla.com/submit-coupon/) · aggiunta negozio disponibile. Verificare costi.
- [Bargain Codes](https://bargain.codes/submit-your-offer/) · pagina offerte. Verificare costi.
- [CouponXoo](https://couponxoo.com/submit-a-coupon) · istruzioni per negozi. Verificare costi.

Dealampel non verificabile in questa ricerca. Altri candidati manuali da qualificare: AVSCoupons, CheckoutSaver, CouponCage, CouponMoto, ShipTheDeal, GrabOn, hotukdeals e mydealz. Nessun collegamento commerciale attivato.

## Ripetere il test offline
Salva il codice seguente come audit_coupons.py e usa `python audit_coupons.py directories.yaml` con Python 3.10+ e PyYAML. Raggruppa per host, quindi moduli diversi su un host condiviso vanno ricontrollati. Il test esamina i dati e non esegue il bot.

```python
"""Offline audit. Python 3.10+ and PyYAML. No submissions or requests."""
from pathlib import Path
from urllib.parse import urlsplit
import sys
import yaml


def audit(data):
    groups = {}
    raw = data['coupon'] + data['coupon_sites']
    for entry in raw:
        url = urlsplit(entry['submitUrl'])
        if url.scheme != 'https' or not url.hostname or url.username:
            raise ValueError('Unexpected URL')
        host = url.hostname.removeprefix('www.')
        groups.setdefault(host, []).append(entry)
    print('Raw:', len(raw), 'Unique hosts:', len(groups))
    for host, rows in sorted(groups.items()):
        if host in {'lookingfortools.com', 'smolsaas.com'}:
            mode = 'exclude-software'
        elif all(x.get('auto') in ('yes', True) and
                 x.get('status') not in ('dead', 'paid') for x in rows):
            mode = 'check-permission'
        else:
            mode = 'manual-review'
        print(mode, rows[0]['name'], host, len(rows), sep=' | ')


if __name__ == '__main__':
    source = Path(sys.argv[1])
    if source.stat().st_size > 2_000_000:
        raise ValueError('Input too large')
    audit(yaml.safe_load(source.read_text(encoding='utf-8')))
```
