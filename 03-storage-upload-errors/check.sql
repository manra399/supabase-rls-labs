-- 1. Buckets: public or not, size limit, files and total size
select b.id as bucket, b.public, b.file_size_limit,
       count(o.id) as files,
       pg_size_pretty(coalesce(sum((o.metadata->>'size')::bigint), 0)) as total_size
from storage.buckets b
left join storage.objects o on o.bucket_id = b.id
group by b.id, b.public, b.file_size_limit
order by coalesce(sum((o.metadata->>'size')::bigint), 0) desc;

-- 2. Storage policies, with the two red flags
select policyname, cmd, roles,
       'public' = any(roles)                                   as applies_to_everyone,
       coalesce(qual, '') || coalesce(with_check, '') not like '%auth.uid()%' as not_per_user
from pg_policies
where schemaname = 'storage' and tablename = 'objects'
order by policyname;
