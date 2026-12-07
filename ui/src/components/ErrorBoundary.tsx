/*
ui/src/components/ErrorBoundary.tsx
Catches render and lazy-chunk loading errors to prevent blank white screens.
*/

import { Component, type ErrorInfo, type ReactNode } from 'react';

interface ErrorBoundaryProps {
  children: ReactNode;
  fallback?: ReactNode | ((error: Error, reset: () => void) => ReactNode);
}

interface ErrorBoundaryState {
  error: Error | null;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.warn('UI boundary caught error:', error, info.componentStack);
  }

  private handleReset = () => {
    this.setState({ error: null });
  };

  render(): ReactNode {
    const { error } = this.state;
    if (!error) return this.props.children;

    if (typeof this.props.fallback === 'function') {
      return this.props.fallback(error, this.handleReset);
    }
    if (this.props.fallback) {
      return this.props.fallback;
    }

    return (
      <div className="dashboard-panel panel-body space-y-3" role="alert">
        <h2 className="panel-title">Something went wrong rendering this view</h2>
        <p className="panel-caption">
          {error.message.includes('dynamically imported module') || error.message.includes('Loading chunk')
            ? 'A newer dashboard build was deployed while this tab was open. Reload the page to fetch the latest assets.'
            : error.message}
        </p>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className="dashboard-button dashboard-button-primary"
            onClick={() => window.location.reload()}
          >
            Reload page
          </button>
          <button
            type="button"
            className="dashboard-button"
            onClick={this.handleReset}
          >
            Try again
          </button>
        </div>
      </div>
    );
  }
}

export default ErrorBoundary;
