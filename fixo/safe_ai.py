"""Optional Gemini recommendations. Only issue IDs and counts leave Fixo."""
import os, json, re
import httpx

def recommendations(result):
    key=os.environ.get('GEMINI_API_KEY','')
    if not key: raise ValueError('Set GEMINI_API_KEY to enable AI recommendations.')
    model=os.environ.get('FIXO_GEMINI_MODEL','gemini-3.5-flash-lite')
    if not re.fullmatch(r'[A-Za-z0-9._-]+',model): raise ValueError('Invalid model configuration.')
    payload={'issue_ids':[f['id'] for f in result['findings']], 'counts':result['counts']}
    try:
        with httpx.Client(timeout=20, follow_redirects=False, trust_env=False) as client:
            r=client.post(f'https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent',headers={'x-goog-api-key':key},json={'contents':[{'parts':[{'text':'Give concise technical SEO recommendations for these detected rule IDs and counts. No invented site facts. Do not provide executable commands. '+json.dumps(payload)}]}],'generationConfig':{'maxOutputTokens':1200}})
        if r.status_code!=200: raise ValueError(f'AI provider returned HTTP {r.status_code}.')
        return '\n'.join(p.get('text','') for p in r.json()['candidates'][0]['content']['parts'])[:6000]
    except (httpx.HTTPError, KeyError, IndexError, TypeError) as exc:
        raise ValueError('AI recommendations unavailable; local findings remain valid.') from exc
