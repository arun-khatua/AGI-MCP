import tkinter as tk
from tkinter import ttk
import actions,portable,tool_policy
from ui_theme import PALETTE as P
def build(nb):
    tabs=tk.Frame(nb,bg=P['card'])
    nb.add(tabs,text='Capabilities')
    specs=actions.TOOLS+[portable.scratch_schema(actions._tool)]
    tools={s['name']:s for s in specs}
    ref=list(portable.catalog())
    bar=tk.Frame(tabs,bg=P['card']);bar.pack(fill='x',padx=12,pady=9)
    q=tk.StringVar();mode=tk.StringVar(value=f'Tools ({len(tools)})')
    ttk.Combobox(bar,textvariable=mode,state='readonly',width=20,values=[mode.get(),f'Reference ({len(ref)})']).pack(side='left')
    tk.Label(bar,text='Search',bg=P['card'],fg=P['text']).pack(side='left',padx=10)
    ttk.Entry(bar,textvariable=q).pack(side='left',fill='x',expand=True)
    count=tk.StringVar()
    tk.Label(bar,textvariable=count,bg=P['card'],fg=P['accent']).pack(side='left',padx=10)
    foot=tk.Frame(tabs,bg=P['card']);foot.pack(side='bottom',fill='x',padx=12,pady=8)
    detail=tk.StringVar()
    toggle=ttk.Button(foot);toggle.pack(side='right')
    tk.Label(foot,textvariable=detail,wraplength=600,justify='left',height=3,bg=P['card'],fg=P['text']).pack(side='left')
    style=ttk.Style()
    style.configure('Tools.Treeview',rowheight=26,background=P['bg'],fieldbackground=P['bg'],foreground=P['text'])
    style.map('Tools.Treeview',background=[('selected','#215877')])
    tree=ttk.Treeview(tabs,columns=('id','name','state'),show='headings',selectmode='browse',style='Tools.Treeview')
    for key,label,w in [('id','#',46),('name','Tool name',535),('state','Status',200)]:
        tree.heading(key,text=label);tree.column(key,width=w,stretch=key=='name')
    scroll=ttk.Scrollbar(tabs,command=tree.yview);scroll.pack(side='right',fill='y')
    tree.configure(yscrollcommand=scroll.set);tree.pack(fill='both',expand=True,padx=10)
    def selected():
        if not tree.selection():return ''
        return tree.item(tree.selection()[0],'values')[1]
    def describe(*_):
        n=selected()
        if n in tools:
            detail.set(tools[n]['description'])
            toggle.configure(text='Enable tool' if n in tool_policy.disabled() else 'Disable tool',state='normal')
        else:
            match=next((r for r in ref if r['name']==n),{})
            detail.set(('Partial match: '+match['alternative']) if match.get('alternative') else 'Reference only. External functions require a compatible provider.' if n else 'Select a row. Enabled tools still follow the permission rules.')
            toggle.configure(state='disabled',text='Unavailable')
    def refresh(*_):
        prev=selected();tree.delete(*tree.get_children())
        off=tool_policy.disabled()
        rows=ref if mode.get().startswith('Reference') else [dict(id=i,name=n,status='Local only' if n=='portable_workspace' else 'Local + HTTP') for i,n in enumerate(tools,1)]
        for r in rows:
            n=r['name'];state='Disabled' if n in off else r['status']
            if q.get().lower() not in (n+' '+state+' '+str(r['id'])).lower():continue
            tree.insert('','end',iid=n,values=(r['id'],n,state))
        count.set(f'{len(tree.get_children())} / {len(rows)}')
        if prev and tree.exists(prev):tree.selection_set(prev);tree.see(prev)
        describe()
    def change():
        n=selected()
        if n in tools:tool_policy.change(n,n in tool_policy.disabled());refresh()
    toggle.configure(command=change)
    tree.bind('<<TreeviewSelect>>',describe)
    for var in (q,mode):var.trace_add('write',refresh)
    refresh()
    return tree,mode,q,toggle
