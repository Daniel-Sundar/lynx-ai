import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '@/hooks/useAuth';
import { LoginPage } from '@/pages/LoginPage';
import { RegisterPage } from '@/pages/RegisterPage';
import { RiskGauge } from '@/components/ui/primitives';

describe('LYNX AI Frontend Core', () => {
  it('renders the LYNX AI login page with branding and demo helper', () => {
    render(
      <AuthProvider>
        <MemoryRouter>
          <LoginPage />
        </MemoryRouter>
      </AuthProvider>,
    );
    expect(screen.getByRole('heading', { name: /LYNX AI/i })).toBeInTheDocument();
    expect(screen.getByText(/Sign In to Command Center/i)).toBeInTheDocument();
    expect(screen.getByText(/Auto-fill/i)).toBeInTheDocument();
  });

  it('renders the LYNX AI registration form', () => {
    render(
      <AuthProvider>
        <MemoryRouter>
          <RegisterPage />
        </MemoryRouter>
      </AuthProvider>,
    );
    expect(screen.getByText(/Create LYNX AI Account/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Register Analyst Account/i })).toBeInTheDocument();
  });

  it('renders numeric and N/A states in RiskGauge honestly', () => {
    const { rerender } = render(<RiskGauge score={84} />);
    expect(screen.getByText('84')).toBeInTheDocument();
    rerender(<RiskGauge score={null} />);
    expect(screen.getByText('N/A')).toBeInTheDocument();
  });
});
