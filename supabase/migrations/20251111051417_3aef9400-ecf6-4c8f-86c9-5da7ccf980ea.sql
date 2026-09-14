-- Fix 1: Make certificates bucket public so files can be viewed/downloaded
UPDATE storage.buckets 
SET public = true 
WHERE id = 'certificates';

-- Fix 2: Allow interviewers to view student profiles for UID lookup
CREATE POLICY "Interviewers can view student profiles"
ON public.profiles
FOR SELECT
TO authenticated
USING (has_role(auth.uid(), 'interviewer'::app_role));