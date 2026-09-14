-- Fix: Enable RLS on user_roles table
-- RLS policies exist but RLS was not enabled
ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;