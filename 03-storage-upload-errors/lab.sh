#!/bin/bash
# Lovable + Supabase storage errors, the quick AI fixes, and the right fix.
# Real supabase/storage-api v1.98.5 (file backend) on Postgres 17. Run ./up.sh first.
set -u
API=localhost:5005; A=11111111-1111-1111-1111-111111111111; B=22222222-2222-2222-2222-222222222222
SVC=$(python3 keys.py service); ANON=$(python3 keys.py anon); TA=$(python3 keys.py $A); TB=$(python3 keys.py $B)
sql(){ docker exec -i stlab-db psql -U postgres -qAt -v ON_ERROR_STOP=0 "$@"; }
up(){ # token path file [upsert]
  curl -s -o /tmp/stlab.out -w '%{http_code}' -X POST "$API/object/uploads/$2" -H "Authorization: Bearer $1" -H 'Content-Type: text/plain' ${4:+-H "x-upsert: true"} --data-binary @"$3"; echo " $(head -c 160 /tmp/stlab.out)"; }
get(){ curl -s -o /tmp/stlab.out -w '%{http_code}' "$API/object/$1/uploads/$3" ${2:+-H "Authorization: Bearer $2"}; echo " $(head -c 80 /tmp/stlab.out)"; }
lst(){ curl -s -X POST "$API/object/list/uploads" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -d "{\"prefix\":\"$2\",\"limit\":100}" | python3 -c "import json,sys;d=json.load(sys.stdin);print(len(d) if isinstance(d,list) else d, [x['name'] for x in d] if isinstance(d,list) else '')"; }
del(){ curl -s -o /tmp/stlab.out -w '%{http_code}' -X DELETE "$API/object/uploads/$2" -H "Authorization: Bearer $1"; echo " $(head -c 120 /tmp/stlab.out)"; }
reset(){ # fresh private bucket, 1 MB limit, no policies; bob's file seeded with the service key
  sql -c "drop policy if exists p_all on storage.objects; drop policy if exists p_ins on storage.objects; drop policy if exists p_sel on storage.objects; drop policy if exists p_upd on storage.objects; drop policy if exists p_del on storage.objects;" >/dev/null 2>&1
  curl -s -X POST "$API/bucket/uploads/empty" -H "Authorization: Bearer $SVC" >/dev/null; curl -s -X DELETE "$API/bucket/uploads" -H "Authorization: Bearer $SVC" >/dev/null
  curl -s -X POST "$API/bucket" -H "Authorization: Bearer $SVC" -H 'Content-Type: application/json' -d '{"id":"uploads","name":"uploads","public":false,"file_size_limit":1048576}' >/dev/null
  curl -s -o /dev/null -X POST "$API/object/uploads/$B/passport.txt" -H "Authorization: Bearer $SVC" -H 'Content-Type: text/plain' --data-binary @bob.txt; }
printf 'Bob Example, passport 123456789 (fake test data)\n' > bob.txt; printf 'alice avatar\n' > alice.txt; head -c 2000000 /dev/zero > big.bin

echo "== 1. Broken: private bucket, no storage policy. Alice uploads her own file"; reset
echo -n "   alice upload: "; up "$TA" "$A/avatar.txt" alice.txt
echo "== 2. Broken: file over the bucket limit (1 MB here; 50 MB is the Free plan cap)"
sql -c "create policy p_all on storage.objects for all to authenticated using (bucket_id='uploads') with check (bucket_id='uploads');" >/dev/null
echo -n "   alice 2 MB upload: "; up "$TA" "$A/video.bin" big.bin; sql -c "drop policy p_all on storage.objects" >/dev/null

echo "== 3. AI fix A: 'make the bucket public'"; reset; sql -c "update storage.buckets set public=true where id='uploads'" >/dev/null
echo -n "   alice upload: "; up "$TA" "$A/avatar.txt" alice.txt
echo -n "   anon GET bob's file by public URL: "; get public "" "$B/passport.txt"
echo -n "   anon list: "; lst "$ANON" "$B"

echo "== 4. AI fix B: policy for all using (bucket_id='uploads'), no role given (= public, includes anon)"; reset
sql -c "create policy p_all on storage.objects for all using (bucket_id='uploads') with check (bucket_id='uploads');" >/dev/null
echo -n "   alice upload: "; up "$TA" "$A/avatar.txt" alice.txt
echo -n "   anon list bob's folder: "; lst "$ANON" "$B"
echo -n "   anon download bob's file: "; get authenticated "$ANON" "$B/passport.txt"
echo -n "   alice overwrites bob's file: "; printf 'replaced by alice\n' > evil.txt; up "$TA" "$B/passport.txt" evil.txt upsert
echo -n "   bob's file now says: "; get authenticated "$SVC" "$B/passport.txt"
echo -n "   anon deletes bob's file: "; del "$ANON" "$B/passport.txt"

echo "== 5. Quota cleanup the AI suggests: delete rows in SQL"; reset
echo "   files on disk before: $(docker exec stlab-api sh -c 'find /var/lib/storage -type f | wc -l')"
echo -n "   delete from storage.objects: "; sql -c "delete from storage.objects where bucket_id='uploads';" 2>&1 | head -1
echo -n "   with storage.allow_delete_query=true: "; sql -c "set storage.allow_delete_query='true'; delete from storage.objects where bucket_id='uploads' returning name;" 2>&1 | tr '\n' ' '; echo
echo "   rows left: $(sql -c "select count(*) from storage.objects where bucket_id='uploads'")  files on disk after: $(docker exec stlab-api sh -c 'find /var/lib/storage -type f | wc -l')"

echo "== 6. Right fix: bucket private, per-user folder policies for authenticated only"; reset
sql >/dev/null <<'SQL'
create policy p_ins on storage.objects for insert to authenticated with check (bucket_id='uploads' and (storage.foldername(name))[1] = (select auth.uid()::text));
create policy p_sel on storage.objects for select to authenticated using (bucket_id='uploads' and (storage.foldername(name))[1] = (select auth.uid()::text));
create policy p_upd on storage.objects for update to authenticated using (bucket_id='uploads' and (storage.foldername(name))[1] = (select auth.uid()::text)) with check (bucket_id='uploads' and (storage.foldername(name))[1] = (select auth.uid()::text));
create policy p_del on storage.objects for delete to authenticated using (bucket_id='uploads' and (storage.foldername(name))[1] = (select auth.uid()::text));
SQL
echo -n "   alice upload own folder: "; up "$TA" "$A/avatar.txt" alice.txt
echo -n "   alice re-upload (upsert): "; up "$TA" "$A/avatar.txt" alice.txt upsert
echo -n "   alice upload into bob's folder: "; up "$TA" "$B/x.txt" alice.txt
echo -n "   alice reads bob's file: "; get authenticated "$TA" "$B/passport.txt"
echo -n "   alice overwrites bob's file: "; up "$TA" "$B/passport.txt" evil.txt upsert
echo -n "   anon list bob's folder: "; lst "$ANON" "$B"
echo -n "   anon public URL: "; get public "" "$B/passport.txt"
echo -n "   bob reads own file: "; get authenticated "$TB" "$B/passport.txt"
echo -n "   alice deletes bob's file: "; del "$TA" "$B/passport.txt"
echo -n "   bob's file still there: "; get authenticated "$TB" "$B/passport.txt"
echo -n "   alice deletes own file (API, frees space): "; del "$TA" "$A/avatar.txt"
echo "storage-api $(curl -s $API/version 2>/dev/null || echo 1.98.5); $(docker exec stlab-db psql -U postgres -Atc 'select version()' | cut -c1-16)"
