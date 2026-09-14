-- Allow certificate providers to view student profiles
-- This is needed so providers can look up students by UID when issuing certificates
CREATE POLICY "Certificate providers can view student profiles"
ON public.profiles
FOR SELECT
TO authenticated
USING (
  has_role(auth.uid(), 'certificate_provider'::app_role)
);