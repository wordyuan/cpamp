import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Select } from './Select';

vi.mock('react-dom', () => ({ createPortal: (node: unknown) => node }));

describe('Select option search', () => {
  let renderer: ReactTestRenderer;
  const onChange = vi.fn();
  const options = [
    { value: 'all', label: 'All' },
    { value: '203.0.113.1', label: '203.0.113.1' },
    { value: '2001:db8::1', label: '2001:db8::1' },
  ];
  const open = () => renderer.root.findByProps({ 'aria-haspopup': 'listbox' }).props.onClick();
  const changeQuery = (value: string) =>
    renderer.root.findByType('input').props.onChange({ target: { value } });

  beforeEach(() => {
    onChange.mockClear();
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    vi.stubGlobal('document', {
      body: {},
      dispatchEvent: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      getElementById: () => null,
    });
    vi.stubGlobal('window', {
      innerHeight: 800,
      innerWidth: 1200,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    act(() => {
      renderer = create(
        <Select
          value="all"
          options={options}
          search={{ placeholder: 'Search IP', emptyLabel: 'No matches' }}
          onChange={onChange}
        />,
        { createNodeMock: () => ({
          getBoundingClientRect: () => ({ left: 10, top: 10, bottom: 46, width: 180 }),
          focus: vi.fn(),
        }) }
      );
    });
    act(open);
  });

  afterEach(() => {
    act(() => renderer.unmount());
    vi.unstubAllGlobals();
  });

  it('reports open, search, scroll near the end and close to the remote loader', () => {
    const onQueryChange = vi.fn();
    const onLoadMore = vi.fn();
    act(() => renderer.update(
      <Select
        value="all"
        options={options}
        search={{ placeholder: 'Search IP', emptyLabel: 'Empty', onQueryChange, onLoadMore }}
        onChange={onChange}
      />
    ));
    expect(onQueryChange).toHaveBeenLastCalledWith('');
    const scroll = (scrollTop: number) => renderer.root.findByProps({ role: 'listbox' }).props
      .onScroll({ currentTarget: { scrollHeight: 1000, clientHeight: 150, scrollTop } });
    scroll(100);
    expect(onLoadMore).not.toHaveBeenCalled();
    scroll(840);
    expect(onLoadMore).toHaveBeenCalledTimes(1);
    act(() => changeQuery(' DB8 '));
    expect(onQueryChange).toHaveBeenLastCalledWith('db8');
    act(() => renderer.root.findByProps({ role: 'option' }).props.onClick());
    expect(onQueryChange).toHaveBeenLastCalledWith(null);
  });

  it('filters labels locally and submits the matching option on click', () => {
    act(() => changeQuery('DB8'));
    expect(onChange).not.toHaveBeenCalled();
    const match = renderer.root.findByProps({ role: 'option' });
    expect(match.children).toEqual(['2001:db8::1']);
    act(() => match.props.onClick());
    expect(onChange).toHaveBeenCalledWith('2001:db8::1');
    act(open);
    expect(renderer.root.findAllByProps({ role: 'option' })).toHaveLength(options.length);
  });

  it('does not commit unmatched text and accepts a filtered option with Enter', () => {
    const enter = () => renderer.root.findByType('input').props.onKeyDown({
      key: 'Enter',
      nativeEvent: {},
      currentTarget: { tagName: 'INPUT' },
      preventDefault: vi.fn(),
    });
    act(() => changeQuery('no-match'));
    expect(renderer.root.findByProps({ role: 'status' }).children).toEqual(['No matches']);
    act(enter);
    expect(onChange).not.toHaveBeenCalled();
    act(() => changeQuery('113.'));
    act(enter);
    expect(onChange).toHaveBeenCalledWith('203.0.113.1');
  });
});
