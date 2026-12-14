import React from 'react';
import { PageHeader } from '../components/AppShell';
import ContactSection from '../components/ContactSection';

export default function ContactPage() {
  return (
    <>
      <PageHeader
        eyebrow="WORKSPACE / CONTACT US"
        title="Contact Us"
        description="Send a verified message to the TesterScan administrator. Free for all users."
      />
      <ContactSection />
    </>
  );
}
