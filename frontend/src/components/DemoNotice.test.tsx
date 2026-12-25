import {cleanup,render,screen} from '@testing-library/react';
import {afterEach,expect,it,vi} from 'vitest';
import {DemoNotice} from './DemoNotice';
afterEach(()=>{cleanup();vi.unstubAllEnvs();});
it('labels the isolated demo and stays absent by default',()=>{vi.stubEnv('VITE_DEMO_MODE','false');const view=render(<DemoNotice/>);expect(screen.queryByLabelText('Demonstration dataset')).toBeNull();vi.stubEnv('VITE_DEMO_MODE','true');view.rerender(<DemoNotice/>);expect(screen.getByLabelText('Demonstration dataset').textContent).toContain('no live source synchronization or LLM generation');});
