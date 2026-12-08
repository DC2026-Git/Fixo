"""Generate reviewable metadata-only diffs for explicitly supplied static HTML."""
import difflib, hashlib, html, re
from bs4 import BeautifulSoup
from .public_audit import AuditError

def preview(source, title, description):
    if len(source.encode('utf-8')) > 400_000: raise AuditError('Source exceeds 400 KB.')
    if not title and not description: raise AuditError('Enter a replacement title or description.')
    if len(title)>120 or len(description)>320 or any(ord(c)<32 for c in title+description): raise AuditError('Invalid metadata length or control characters.')
    # Do not reserialize the full document; restrict edits to existing literal head metadata.
    soup=BeautifulSoup(source,'html.parser')
    heads=list(re.finditer(r'<head\s*>[\s\S]*?</head\s*>',source,re.I))
    if len(heads)!=1 or len(soup.find_all('head'))!=1: raise AuditError('Requires one literal static HTML head; templates need manual review.')
    m=heads[0]; section=m.group(); updated=section
    if re.search(r'<!--|<script\b|<template\b|<noscript\b|<\?|\{\{|\{%|<%|<style\b',section,re.I): raise AuditError('Complex head markup requires manual implementation; no patch generated.')
    if title:
        matches=list(re.finditer(r'<title\s*>[^<]*</title\s*>',updated,re.I))
        if len(matches)!=len(soup.find_all('title')) or len(matches)>1: raise AuditError('Ambiguous title markup.')
        replacement='<title>'+html.escape(title)+'</title>'
        if matches:
            x=matches[0]; updated=updated[:x.start()]+replacement+updated[x.end():]
        else: updated=re.sub(r'</head\s*>',lambda _:replacement+'\n</head>',updated,count=1,flags=re.I)
    if description:
        tags=[]
        for x in re.finditer(r'<meta\b[^<>]*>',updated,re.I):
            tag=BeautifulSoup(x.group(),'html.parser').find('meta')
            if tag and str(tag.get('name','')).lower()=='description': tags.append(x)
        originals=soup.find_all('meta',attrs={'name':lambda v:v and v.lower()=='description'})
        if len(tags)!=len(originals) or len(tags)>1: raise AuditError('Ambiguous description markup.')
        replacement='<meta name="description" content="'+html.escape(description,quote=True)+'">'
        if tags:
            x=tags[0]; updated=updated[:x.start()]+replacement+updated[x.end():]
        else: updated=re.sub(r'</head\s*>',lambda _:replacement+'\n</head>',updated,count=1,flags=re.I)
    after=source[:m.start()]+updated+source[m.end():]
    return {'original_sha256':hashlib.sha256(source.encode()).hexdigest(),'diff':''.join(difflib.unified_diff(source.splitlines(True),after.splitlines(True),fromfile='original.html',tofile='proposed.html')),'html':after}
