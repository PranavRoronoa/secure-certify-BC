-- Create enum for user roles
CREATE TYPE public.app_role AS ENUM ('certificate_provider', 'student', 'interviewer', 'student_admin');

-- Create enum for certificate status
CREATE TYPE public.certificate_status AS ENUM ('draft', 'issued', 'revoked');

-- Create enum for access request status
CREATE TYPE public.access_request_status AS ENUM ('pending', 'approved', 'denied');

-- Create profiles table
CREATE TABLE public.profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL,
  avatar_url TEXT,
  student_uid TEXT UNIQUE, -- Unique ID for students
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

-- Enable RLS on profiles
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

-- Create user_roles table (separate for security)
CREATE TABLE public.user_roles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE NOT NULL,
  role app_role NOT NULL,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  UNIQUE(user_id, role)
);

-- Enable RLS on user_roles
ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;

-- Create certificates table
CREATE TABLE public.certificates (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  student_uid TEXT NOT NULL,
  student_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  provider_id UUID REFERENCES auth.users(id) ON DELETE CASCADE NOT NULL,
  certificate_name TEXT NOT NULL,
  file_url TEXT NOT NULL,
  file_type TEXT NOT NULL,
  status certificate_status NOT NULL DEFAULT 'issued',
  issued_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

-- Enable RLS on certificates
ALTER TABLE public.certificates ENABLE ROW LEVEL SECURITY;

-- Create access_requests table
CREATE TABLE public.access_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  interviewer_id UUID REFERENCES auth.users(id) ON DELETE CASCADE NOT NULL,
  student_id UUID REFERENCES auth.users(id) ON DELETE CASCADE NOT NULL,
  student_uid TEXT NOT NULL,
  status access_request_status NOT NULL DEFAULT 'pending',
  approved_certificate_ids UUID[] DEFAULT '{}',
  requested_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  responded_at TIMESTAMP WITH TIME ZONE,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  UNIQUE(interviewer_id, student_id)
);

-- Enable RLS on access_requests
ALTER TABLE public.access_requests ENABLE ROW LEVEL SECURITY;

-- Create security definer function to check roles
CREATE OR REPLACE FUNCTION public.has_role(_user_id UUID, _role app_role)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.user_roles
    WHERE user_id = _user_id
      AND role = _role
  )
$$;

-- Create function to handle new user profile creation
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO public.profiles (id, full_name, email)
  VALUES (
    NEW.id,
    COALESCE(NEW.raw_user_meta_data->>'full_name', ''),
    NEW.email
  );
  RETURN NEW;
END;
$$;

-- Create trigger for new user profile creation
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW
  EXECUTE FUNCTION public.handle_new_user();

-- Create function to update updated_at timestamp
CREATE OR REPLACE FUNCTION public.update_updated_at_column()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

-- Create triggers for updated_at
CREATE TRIGGER update_profiles_updated_at
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW
  EXECUTE FUNCTION public.update_updated_at_column();

CREATE TRIGGER update_certificates_updated_at
  BEFORE UPDATE ON public.certificates
  FOR EACH ROW
  EXECUTE FUNCTION public.update_updated_at_column();

CREATE TRIGGER update_access_requests_updated_at
  BEFORE UPDATE ON public.access_requests
  FOR EACH ROW
  EXECUTE FUNCTION public.update_updated_at_column();

-- RLS Policies for profiles
CREATE POLICY "Users can view their own profile"
  ON public.profiles FOR SELECT
  USING (auth.uid() = id);

CREATE POLICY "Users can update their own profile"
  ON public.profiles FOR UPDATE
  USING (auth.uid() = id);

CREATE POLICY "Student admins can view all profiles"
  ON public.profiles FOR SELECT
  USING (public.has_role(auth.uid(), 'student_admin'));

CREATE POLICY "Student admins can update all profiles"
  ON public.profiles FOR UPDATE
  USING (public.has_role(auth.uid(), 'student_admin'));

-- RLS Policies for user_roles
CREATE POLICY "Users can view their own roles"
  ON public.user_roles FOR SELECT
  USING (auth.uid() = user_id);

CREATE POLICY "Users can insert their own roles during signup"
  ON public.user_roles FOR INSERT
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Student admins can view all roles"
  ON public.user_roles FOR SELECT
  USING (public.has_role(auth.uid(), 'student_admin'));

CREATE POLICY "Student admins can manage roles"
  ON public.user_roles FOR ALL
  USING (public.has_role(auth.uid(), 'student_admin'));

-- RLS Policies for certificates
CREATE POLICY "Certificate providers can view their issued certificates"
  ON public.certificates FOR SELECT
  USING (auth.uid() = provider_id);

CREATE POLICY "Students can view their certificates"
  ON public.certificates FOR SELECT
  USING (auth.uid() = student_id);

CREATE POLICY "Certificate providers can insert certificates"
  ON public.certificates FOR INSERT
  WITH CHECK (
    auth.uid() = provider_id 
    AND public.has_role(auth.uid(), 'certificate_provider')
  );

CREATE POLICY "Certificate providers can update their certificates"
  ON public.certificates FOR UPDATE
  USING (auth.uid() = provider_id);

CREATE POLICY "Interviewers can view approved certificates"
  ON public.certificates FOR SELECT
  USING (
    EXISTS (
      SELECT 1 FROM public.access_requests
      WHERE access_requests.interviewer_id = auth.uid()
        AND access_requests.student_id = certificates.student_id
        AND access_requests.status = 'approved'
        AND certificates.id = ANY(access_requests.approved_certificate_ids)
    )
  );

CREATE POLICY "Student admins can view all certificates"
  ON public.certificates FOR SELECT
  USING (public.has_role(auth.uid(), 'student_admin'));

-- RLS Policies for access_requests
CREATE POLICY "Interviewers can view their requests"
  ON public.access_requests FOR SELECT
  USING (auth.uid() = interviewer_id);

CREATE POLICY "Students can view requests for their certificates"
  ON public.access_requests FOR SELECT
  USING (auth.uid() = student_id);

CREATE POLICY "Interviewers can create access requests"
  ON public.access_requests FOR INSERT
  WITH CHECK (
    auth.uid() = interviewer_id 
    AND public.has_role(auth.uid(), 'interviewer')
  );

CREATE POLICY "Students can update access requests for their certificates"
  ON public.access_requests FOR UPDATE
  USING (auth.uid() = student_id);

CREATE POLICY "Student admins can view all access requests"
  ON public.access_requests FOR SELECT
  USING (public.has_role(auth.uid(), 'student_admin'));

-- Create storage bucket for certificates
INSERT INTO storage.buckets (id, name, public)
VALUES ('certificates', 'certificates', false);

-- Storage policies for certificates bucket
CREATE POLICY "Certificate providers can upload certificates"
  ON storage.objects FOR INSERT
  WITH CHECK (
    bucket_id = 'certificates' 
    AND public.has_role(auth.uid(), 'certificate_provider')
  );

CREATE POLICY "Certificate providers can view their uploads"
  ON storage.objects FOR SELECT
  USING (
    bucket_id = 'certificates' 
    AND auth.uid()::text = (storage.foldername(name))[1]
  );

CREATE POLICY "Students can view their certificates"
  ON storage.objects FOR SELECT
  USING (
    bucket_id = 'certificates'
    AND EXISTS (
      SELECT 1 FROM public.certificates
      WHERE certificates.file_url LIKE '%' || storage.objects.name
        AND certificates.student_id = auth.uid()
    )
  );

CREATE POLICY "Interviewers can view approved certificates"
  ON storage.objects FOR SELECT
  USING (
    bucket_id = 'certificates'
    AND EXISTS (
      SELECT 1 FROM public.certificates c
      INNER JOIN public.access_requests ar 
        ON ar.student_id = c.student_id
        AND c.id = ANY(ar.approved_certificate_ids)
      WHERE ar.interviewer_id = auth.uid()
        AND ar.status = 'approved'
        AND c.file_url LIKE '%' || storage.objects.name
    )
  );

CREATE POLICY "Student admins can view all certificates"
  ON storage.objects FOR SELECT
  USING (
    bucket_id = 'certificates'
    AND public.has_role(auth.uid(), 'student_admin')
  );

-- Enable realtime for access_requests
ALTER PUBLICATION supabase_realtime ADD TABLE public.access_requests;

-- Create indexes for better performance
CREATE INDEX idx_certificates_student_id ON public.certificates(student_id);
CREATE INDEX idx_certificates_provider_id ON public.certificates(provider_id);
CREATE INDEX idx_certificates_student_uid ON public.certificates(student_uid);
CREATE INDEX idx_access_requests_student_id ON public.access_requests(student_id);
CREATE INDEX idx_access_requests_interviewer_id ON public.access_requests(interviewer_id);
CREATE INDEX idx_user_roles_user_id ON public.user_roles(user_id);
CREATE INDEX idx_profiles_student_uid ON public.profiles(student_uid);