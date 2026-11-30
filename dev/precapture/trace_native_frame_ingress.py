"""Original settings -> capture snapshot -> native Frame factory, offline.

OS/message memory, register storage, object-pool backing and a stock default
mode object are declared fixtures. Frame and holder constructors execute.
Unconnected camera requests stop before transport; no sensor completion,
manually composed Frame, invented SDK success, device I/O or hashes.
"""
import argparse
import json
import struct
import traceback
from collections import deque
from pathlib import Path
from elftools.elf.elffile import ELFFile

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE
from unicorn import arm_const as R
from support.capture_native import NativeCapture, BASE, STACK, STOP
from support.stock_properties import property_bytes
from support.backing_config import REGIONS
from support.reference import SPECS

TASK_ROOT = Path('E:/CodexData/a7c2-precapture-20261110')
POOL, MANAGER, ARENA = 0x110ec44, 0x110ec34, 0x38000000
CONTEXT, TASK, SEM = 0x31000000, 0x31002000, 0x1b29a48 + 13 * 20


def trace(bundle, stock, out):
    out.mkdir(exist_ok=False)
    cp = (bundle / 'cp-fixed-precapture.bin').read_bytes()
    backup = stock.read_bytes()
    n = NativeCapture(cp, cpu_model=R.UC_CPU_ARM_CORTEX_A15)
    n.external.clear()
    u = n.u
    events, history, boundary = [], deque(maxlen=32), {}
    native_frames = []
    stage = 'setup'

    def mapped(at, size):
        begin, end = at & ~4095, (at + size + 4095) & ~4095
        for lo, hi, _ in sorted(u.mem_regions()):
            if hi < begin:
                continue
            if lo >= end:
                break
            if begin < lo:
                u.mem_map(begin, lo - begin)
            begin = max(begin, hi + 1)
        if begin < end:
            u.mem_map(begin, end - begin)

    # Explicit zeroed CP BSS/work areas. These are not image-pool allocations.
    mapped(0x1100000, 0x1800000)
    mapped(0x2700000, 0x400000)
    mapped(ARENA, 12 * 0x67b8)
    mapped(0x38100000, 0x1000)  # Original auxiliary pool's 16-byte nodes.
    mapped(0x39000000, 0x2000)  # Native event-flag control-block backing.
    mapped(0x2c16000, 0x2000)  # Original task136 stack descriptor.
    mapped(0x2c14000, 0x2000)  # Adjacent original task135 stack.
    mapped(0x2c18000, 0x6000)  # Original task137/138 stack descriptors.
    mapped(CONTEXT, 0x10000)
    mapped(0x3a000000, 0x10000)
    mapped(0x32100000, 0x100000)
    mapped(0xf5400000, 0x10000)  # ISP register storage fixture, no sensor/IRQ.
    mapped(0xf1388000, 0x1000)  # Original clock/control register storage.
    mapped(0xf4800000, 0x1000)  # Original SDK register storage.
    mapped(0xf4830000, 0x1000)  # Original parameter/DSP control registers.
    mapped(0xf1000000, 0x400000)  # GPIO register storage, no completion injection.
    mapped(STACK, 0x10000)

    def put(at, *values):
        u.mem_write(at, struct.pack('<' + 'I' * len(values), *values))

    def word(at):
        return struct.unpack('<I', u.mem_read(at, 4))[0]

    regs = (R.UC_ARM_REG_R0, R.UC_ARM_REG_R1, R.UC_ARM_REG_R2, R.UC_ARM_REG_R3)

    next_message = 0x3a000020
    next_metadata = 0x32100000
    metadata = {}
    event_flags = {}
    pending = {}
    resource_seed_loaded = False
    message_allocations = {}
    replies = []
    resource_incoming = []
    control_owner_initialized = False
    # Discover native worker owners from the original enqueue itself. The
    # pipeline also uses Task161/MBF70; observing only55..58 strands its Frame.
    native_workers = {}
    spec = SPECS['a7c2-2.01']
    task_count = spec['task_count']
    task_descriptors = spec['task_names'] - task_count*4 - 4 - task_count*40

    def actor(cpu, at, size, _):
        nonlocal next_message, next_metadata
        history.append(hex(at))
        value = 0
        if at == 0x5653a8:
            route=cpu.reg_read(R.UC_ARM_REG_R0)
            events.append(dict(event='native_IPC_receive',route=hex(route),
                               caller=hex(cpu.reg_read(R.UC_ARM_REG_LR)),
                               pending_replies=len(replies)))
            if not stage.startswith('native_DMM_async') and not replies:
                boundary.update(route=hex(route),caller=hex(cpu.reg_read(R.UC_ARM_REG_LR)),
                                receive_without_connected_source=True)
                raise NotImplementedError('Native receive has no connected source: '+hex(route))
        if at in (0xb0de6e, 0xb0ded6):
            events.append(dict(event='original_capture_kind_publication',PC=hex(at),
                               arguments=[hex(cpu.reg_read(r)) for r in regs],
                               native_cache_kind=word(0x171f4d8+8)))
        if at in (0x50ff1c, 0x510094):
            args = [cpu.reg_read(r) for r in regs]
            row = dict(event='native_callback_job', PC=hex(at),
                       arguments=[hex(v) for v in args])
            if at == 0x50ff1c:
                row.update(task=word(args[0]+0x14),box=word(args[0]+0x18),
                           descriptor=[hex(word(args[1]+i*4)) for i in range(5)])
                task, box = row['task'], row['box']
                descriptor = struct.unpack_from('<10I',cp,task_descriptors+(task-1)*40)
                length, stack = descriptor[4:6]
                mapped(stack,length)
                native_workers[task] = (task,box,args[0],stack+length-0x100)
            events.append(row)
        if at in (0x483364, 0x4833c8, 0x4833d0, 0x48347e, 0xb10518,
                  0xb10264, 0x46ed08, 0x487214, 0x49a970, 0x4875d0,
                  0xb11b28, 0xb11d32, 0x47a168):
            args = [cpu.reg_read(r) for r in regs]
            row = dict(event='native_pipeline_decision', PC=hex(at),
                       arguments=[hex(v) for v in args],
                       queue=[word(0x1a45c70+i*4) for i in range(8)])
            if at in (0xb10518, 0x46ed08, 0x487214, 0x49a970, 0x4875d0):
                row['holder_words'] = [hex(word(args[0]+i*4)) for i in range(10)]
            if at == 0x4833d0:
                row['profile'] = args[0]
            if at == 0x483364:
                f = word(args[1])
                row['Frame_fields'] = {hex(off):hex(word(f+off)) for off in
                                       (0x210,0x5c10,0x617c,0x66e8)}
            if at == 0x48347e:
                row['selection'] = [hex(word(cpu.reg_read(R.UC_ARM_REG_R8)+i*4))
                                    for i in range(5)]
            events.append(row)
        if at == 0x475396:
            address = cpu.reg_read(R.UC_ARM_REG_R0)
            if address:
                native_frames.append(dict(address=hex(address), reference_count=word(address+4),
                    counter=word(address+0x208), kind=word(address+0x210),
                    marker=word(address+0x66e8), parent=hex(word(address+0x5aa0)),
                    RAW_handle=hex(word(address+0x5adc))))
                (out / 'native-producer-frame.bin').write_bytes(bytes(u.mem_read(address,0x67b8)))
        if at == 0xbec01c and cpu.reg_read(R.UC_ARM_REG_R0) == 0x61003c:
            pending.update(context=cpu.context_save(), rpc=True,
                           message=cpu.reg_read(R.UC_ARM_REG_R1))
            cpu.emu_stop()
            return
        if at in (0xb08e8e, 0xb08e9c, 0xb08ea2):
            events.append(dict(event='native_descriptor_subchain', PC=hex(at)))
        if at in (0xb0f754, 0x47946c, 0xb0f904):
            events.append(dict(event='native_Frame_pool_entry', PC=hex(at),
                               manager=word(MANAGER), free=word(POOL + 8),
                               pool=[hex(word(POOL + i * 4)) for i in range(5)]))
        if at == 0x564fac:
            events.append(dict(event='native_bus_dependency',
                               arguments=[hex(cpu.reg_read(r)) for r in regs],
                               caller=hex(cpu.reg_read(R.UC_ARM_REG_LR))))
        if at in (0x5ee450, 0x5ee598, 0x5ee5a0, 0x5ee6e8):
            events.append(dict(event='native_context_lock', entry=hex(at),
                               r0=hex(cpu.reg_read(R.UC_ARM_REG_R0)),
                               r1=hex(cpu.reg_read(R.UC_ARM_REG_R1)),
                               cpsr=hex(cpu.reg_read(R.UC_ARM_REG_CPSR)),
                               context=hex(word(0x1b30708)),
                               mode=word(CONTEXT + 0x40), maximum=word(0xeb576c)))
        if at == 0x5e9f9c:
            event, mask, mode, output = [cpu.reg_read(r) for r in regs]
            control = word(0x1b311a4 + (event - 1) * 4)
            events.append(dict(event='native_event_flag_wait', id=event, mask=hex(mask),
                               mode=hex(mode), pattern=hex(word(control + 12)),
                               caller=hex(cpu.reg_read(R.UC_ARM_REG_LR)),
                               MBF_pending={str(i):word(0x1b2f8cc+(i-1)*40+0x24)
                                            for i in (56,57,58)}))
            pattern = word(control + 12)
            satisfied = bool(pattern & mask) if mode & 1 else pattern & mask == mask
            if not satisfied and not stage.startswith('native_Task'):
                pending.update(context=cpu.context_save(), event=event, mask=mask,
                               mode=mode, control=control)
                cpu.emu_stop()
                return
        if at in (0x510728, 0x510790):
            key, dst, limit = [cpu.reg_read(r) for r in regs[:3]]
            events.append(dict(event='backup_read_request', wrapper=hex(at), key=hex(key),
                               destination=hex(dst), limit=limit))
            data, meta = property_bytes(backup, key)
            assert len(data) <= limit, (hex(key), len(data), limit)
            u.mem_write(dst, data)
            value = len(data)
            events.append(dict(actor='original_backup_read', key=hex(key),
                               destination=hex(dst), bytes=len(data), source=meta))
        elif at == 0x565204:
            route, dst, length = [cpu.reg_read(r) for r in regs[:3]]
            address = next_message
            next_message += (length + 31) & ~15
            put(address - 12, route, length, 0)
            put(dst, address)
            message_allocations[address] = (route, length)
            events.append(dict(actor='message_memory_allocate', route=hex(route), bytes=length))
        elif at == 0x565300 and cpu.reg_read(R.UC_ARM_REG_R1) in message_allocations:
            address = cpu.reg_read(R.UC_ARM_REG_R1)
            del message_allocations[address]
            events.append(dict(actor='message_memory_free', address=hex(address)))
        elif at == 0x5653a8 and stage.startswith('native_DMM_async'):
            route, destination = [cpu.reg_read(r) for r in regs[:2]]
            assert route == 0x61003c
            message = resource_incoming.pop(0)
            put(destination, message)
            events.append(dict(actor='IPC_original_worker_receive',message=hex(message)))
        elif at == 0x5653a8 and replies and not stage.startswith('native_DMM'):
            route, destination = [cpu.reg_read(r) for r in regs[:2]]
            response = replies.pop(0)
            put(destination, response)
            events.append(dict(actor='IPC_reply_receive', receiver=hex(route), message=hex(response)))
        elif at == 0xbe92ec:
            key = cpu.reg_read(R.UC_ARM_REG_R0)
            data, source = property_bytes(backup, key)
            assert len(data) == 4
            value = int.from_bytes(data, 'little')
            events.append(dict(actor='backup_registry_u32', key=hex(key), value=hex(value), source=source))
        elif at == 0x510800:
            events.append(dict(actor='backup_change_subscription',
                               arguments=[hex(cpu.reg_read(r)) for r in regs]))
        elif at in (0x5f503c, 0x5f5384):
            events.append(dict(actor='single_task_registry_lock', entry=hex(at),
                               lock=cpu.reg_read(R.UC_ARM_REG_R0),
                               caller=hex(cpu.reg_read(R.UC_ARM_REG_LR))))
        elif at in (0x5e9834, 0x5e9cc4):
            event, mask = [cpu.reg_read(r) for r in regs[:2]]
            old = event_flags.get(event, 0)
            event_flags[event] = old | mask if at == 0x5e9834 else old & mask
            events.append(dict(actor='RTOS_event_notification',
                               entry=hex(at), event=event, bits=hex(mask),
                               stored=hex(event_flags[event])))
            return  # Execute the original operation on native control blocks.
        elif at == 0x5f5710:
            assert word(CONTEXT) == word(CONTEXT + 4)
            events.append(dict(actor='same_task_reschedule'))
        elif at == 0x4b5fe4:
            owner,route,message,length=[cpu.reg_read(r) for r in regs]
            events.append(dict(actor='S1_control_post_transport',owner=hex(owner),
                               route=hex(route),payload=bytes(u.mem_read(message,length)).hex(),
                               control_completion_consumed=False))
        elif at == 0x61dbe0:
            events.append(dict(actor='process_exit_registration',
                               arguments=[hex(cpu.reg_read(r)) for r in regs]))
        elif at in (0x618aec, 0x5644f0):
            # OSAL's original allocator dispenses 64-byte control blocks.
            length = 64 if at == 0x5644f0 else cpu.reg_read(R.UC_ARM_REG_R0)
            value = next_metadata
            next_metadata += (length + 15) & ~15
            metadata[value] = length
            events.append(dict(actor='metadata_heap_allocate', entry=hex(at), address=hex(value), bytes=length))
        elif at == 0x618b8c:
            address = cpu.reg_read(R.UC_ARM_REG_R0)
            del metadata[address]
            events.append(dict(actor='metadata_heap_free', address=hex(address)))
        elif at in (0xbeb7dc, 0xbeb838):
            address = cpu.reg_read(R.UC_ARM_REG_R0)
            if at == 0xbeb7dc:
                assert word(address) == 0
                put(address, 0x80000002)
            else:
                assert word(address) == 0x80000002
                put(address, 0)
            events.append(dict(actor='single_task_OSAL_spinlock', entry=hex(at), address=hex(address)))
        elif at == 0x5feb50 and 0x3b000000 <= cpu.reg_read(R.UC_ARM_REG_R0) < 0x3b040000:
            # Declared shared-metadata RAM has an identity mapping in this
            # independent model. Other physical translations remain native.
            value = cpu.reg_read(R.UC_ARM_REG_R0)
        elif at == 0x564b38:
            route, message = [cpu.reg_read(r) for r in regs[:2]]
            if stage.startswith('native_DMM_async'):
                replies.append(message)
                events.append(dict(actor='original_DMM_async_reply_delivery',
                                   destination=hex(route),message=hex(message),
                                   reply=bytes(u.mem_read(message,word(message-8))).hex()))
                cpu.reg_write(R.UC_ARM_REG_R0,0)
                cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
                return
            if route == 0x90040193 and int.from_bytes(u.mem_read(message+2,2),'little') == 0xd009:
                pending.update(context=cpu.context_save(), rpc=True, control_request=True,
                               message=message, send_then_receive=True)
                cpu.emu_stop()
                return
            if stage.startswith('native_ControlD009') and int.from_bytes(u.mem_read(message+2,2),'little') == 0xd009:
                replies.append(message)
                events.append(dict(actor='original_D009_reply_delivery', destination=hex(route),
                                   reply=bytes(u.mem_read(message,word(message-8))).hex()))
                cpu.reg_write(R.UC_ARM_REG_R0,0)
                cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
                return
            if route == 0x61003c:
                pending.update(context=cpu.context_save(), rpc=True,
                               message=message, asynchronous_worker=True)
                cpu.emu_stop()
                return
            if route == 0x901502c7:
                data = bytes(u.mem_read(message, word(message - 8)))
                (out / 'pending-camera-request.bin').write_bytes(data)
                pending.update(context=cpu.context_save(),rpc=True,
                               camera_request=True,message=message)
                cpu.emu_stop()
                return
            events.append(dict(actor='control_notification_transport', route=hex(route),
                               payload=bytes(u.mem_read(message, word(message - 8))).hex()))
        elif at in (0xb4457a, 0xb4361c, 0x605c3c, 0x6031b4, 0x59d7dc):
            text = (bytes(u.mem_read(cpu.reg_read(R.UC_ARM_REG_R0), 160)).split(b'\0',1)[0]
                    if at in (0xb4457a, 0x6031b4) else b'')
            events.append(dict(actor='diagnostic_output', address=hex(at),
                               format=text.decode('utf-8', errors='replace'),
                               arguments=[hex(cpu.reg_read(r)) for r in regs[1:]]))
        else:
            return
        cpu.reg_write(R.UC_ARM_REG_R0, value)
        cpu.reg_write(R.UC_ARM_REG_PC, cpu.reg_read(R.UC_ARM_REG_LR))

    def fault(cpu, kind, at, size, value, _):
        events.append(dict(event='unmapped_native_input', address=hex(at), bytes=size,
                           PC=hex(cpu.reg_read(R.UC_ARM_REG_PC))))
        return False

    u.hook_add(UC_HOOK_CODE, actor)
    u.hook_add(UC_HOOK_MEM_INVALID, fault)
    def parameter_write(cpu,kind,address,size,value,_):
        events.append(dict(event='capture_parameter_store',address=hex(address),bytes=size,
                           value=hex(value),PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),
                           LR=hex(cpu.reg_read(R.UC_ARM_REG_LR))))
    u.hook_add(UC_HOOK_MEM_WRITE,parameter_write,begin=0x171f4e0,end=0x171f4e3)
    u.hook_add(UC_HOOK_MEM_WRITE,parameter_write,begin=ARENA+0x5c10,end=ARENA+0x5c13)
    u.reg_write(R.UC_ARM_REG_CPSR, 0x13)
    u.cpr_write(15, 0, 1, 0, 2, 0, False, 0xf00000)
    u.reg_write(R.UC_ARM_REG_FPEXC, 0x40000000)
    def execute(label, at, *args, stop=STOP, sp=STACK + 0x8000, thumb=True, budget=500000):
        nonlocal stage, resource_seed_loaded, control_owner_initialized
        stage = label
        for r, v in zip(regs, args):
            u.reg_write(r, v)
        u.reg_write(R.UC_ARM_REG_SP, sp)
        u.reg_write(R.UC_ARM_REG_LR, STOP | 1)
        n.stops = {stop}
        pending.clear()
        u.emu_start(at | int(thumb), stop, count=budget)
        while pending:
            waiting = dict(pending)
            pending.clear()
            if waiting.get('rpc'):
                if waiting.get('camera_request'):
                    execute('native_Caif_request_recipient',0x237064,waiting['message'],
                            sp=STACK+0x3000)
                    events.append(dict(event='original_GPIO_request_delivered',
                                       command=hex(word(waiting['message'])),
                                       native_handler='0x237064',completion_injected=False))
                    u.context_restore(waiting['context'])
                    resume=u.reg_read(R.UC_ARM_REG_LR)
                    u.reg_write(R.UC_ARM_REG_R0,0)
                    u.reg_write(R.UC_ARM_REG_PC,resume)
                    stage=label
                    u.emu_start(resume,stop,count=budget)
                    continue
                if waiting.get('control_request'):
                    if not control_owner_initialized:
                        execute('native_ControlD009_owner_constructor',0xae2010,0x30000000,
                                sp=STACK+0x6000)
                        control_owner_initialized=True
                    message=waiting['message']
                    execute('native_ControlD009_query_and_reply',0xae1cee,
                            0x30000000,message,word(message-12),sp=STACK+0x6000,
                            stop=0xae1d0c)
                    events.append(dict(event='original_control_D009_getter_executed',
                                       handler='0xae1cee',getter='0xae0d32',
                                       constructed_owner_is_fixture=True,
                                       value=word(0x30000000+0x2ac+0x10)))
                    u.context_restore(waiting['context'])
                    resume=u.reg_read(R.UC_ARM_REG_LR)
                    u.reg_write(R.UC_ARM_REG_R0,0)
                    u.reg_write(R.UC_ARM_REG_PC,resume)
                    stage=label
                    u.emu_start(resume,stop,count=budget)
                    continue
                if not resource_seed_loaded:
                    seed = TASK_ROOT / 'isp-mpr-frame-01/frame-allocator-seed'
                    info = json.loads((seed / 'complete.json').read_text())
                    for address, length in REGIONS:
                        mapped(address, length)
                        u.mem_write(address, (seed / (hex(address) + '.bin')).read_bytes())
                    u.mem_write(0x120614c, bytes.fromhex(info['diagnostic']))
                    # Original shared-record pointer construction and clears;
                    # bare allocator seed omitted this metadata RAM binding.
                    mapped(0x3b000000, 0x40000)
                    u.reg_write(R.UC_ARM_REG_R6,0x3b000000)
                    execute('native_DMM_shared_record_initialization',0xc1dd82,
                            stop=0xc1deb6)
                    # Bind native shared pointers only; the later allocator
                    # initializer must not reset the already-owned seed.
                    execute('native_DMM_worker_shared_bindings_prefix',0xc1b8ce,0,
                            stop=0xc1b98c)
                    events.append(dict(event='existing_native_DMM_seed_loaded',
                                       one_preexisting_owned_handle=hex(info['handle']),
                                       seed_allocation_audit_rerun=False))
                    resource_seed_loaded = True
                message = waiting['message']
                length = word(message - 8)
                before = bytes(u.mem_read(message, length))
                u.reg_write(R.UC_ARM_REG_CPSR, 0x13)
                if waiting.get('asynchronous_worker'):
                    resource_incoming.append(message)
                    execute('native_DMM_async_worker_prefix',0xc1b9f0,
                            sp=STACK+0x5000,stop=0xc1ba1a)
                    execute('native_DMM_async_worker_cycle',0xc1ba1a,
                            sp=u.reg_read(R.UC_ARM_REG_SP),stop=0xc1bcba)
                    response = replies[-1]
                    recipient = '0xc1b9f0 -> 0xc1bcbc'
                else:
                    execute('native_DMM61003C_handler',0xc1e20a,message,sp=STACK+0x5000)
                    response = message
                    recipient = '0xc1e20a'
                events.append(dict(actor='synchronous_IPC_transport', route='0x61003c',
                                   native_recipient=recipient, request=before.hex(),
                                   reply=bytes(u.mem_read(response,word(response-8))).hex()))
                if waiting.get('send_then_receive'):
                    replies.append(message)
                u.context_restore(waiting['context'])
                # Only transport is an actor; original recipient produced the
                # complete in-place reply, including any operation error.
                resume = u.reg_read(R.UC_ARM_REG_LR)
                u.reg_write(R.UC_ARM_REG_R0, 0)
                u.reg_write(R.UC_ARM_REG_PC, resume)
                stage = label
                u.emu_start(resume, stop, count=budget)
                continue
            runnable = [w for w in native_workers.values()
                        if word(0x1b2f8cc + (w[1]-1)*40 + 0x24)]
            if not runnable:
                raise NotImplementedError('Native event wait has no queued producer')
            task, box, owner, stack = runnable[0]
            events.append(dict(actor='RTOS_task_switch', to_task=task,
                               waiting_event=waiting['event'], mask=hex(waiting['mask'])))
            worker('native_Task'+str(task)+'_queued_job',runnable[0])
            u.context_restore(waiting['context'])
            stage = label
            u.emu_start(u.reg_read(R.UC_ARM_REG_PC) | 1, stop, count=budget)
        assert u.reg_read(R.UC_ARM_REG_PC) == stop, hex(u.reg_read(R.UC_ARM_REG_PC))
        result = u.reg_read(R.UC_ARM_REG_R0)
        events.append(dict(event='original_return', stage=label, entry=hex(at), result=hex(result)))
        return result

    def worker(label,w):
        task,box,owner,stack=w
        previous=word(CONTEXT),word(CONTEXT+4)
        # Original get_tid computes the index in the native88-byte TCB table.
        # These are scheduler inputs, not a stubbed Task::is_current result.
        tcb=word(0x1b30d30)+(task-1)*88
        put(CONTEXT,tcb,tcb)
        try:
            u.reg_write(R.UC_ARM_REG_CPSR,0x13)
            return execute(label,0x510020,owner,sp=stack,stop=0x510096)
        finally:
            put(CONTEXT,*previous)

    try:
        execute('original_CP_BSS_clear', 0x60d334, stop=0x60d358, thumb=False, budget=3000000)
        put(0x1b30708, CONTEXT)
        put(0x1b30d30, CONTEXT + 0x4000)
        put(CONTEXT, TASK, TASK)
        put(CONTEXT + 0xc, 1)
        put(0x1b29194 + 53 * 4, CONTEXT + 0x1000)
        put(0x1b29194 + 107 * 4, CONTEXT + 0x1100)
        put(SEM, SEM, SEM, CONTEXT + 0x3000, 0, 0)
        flag_count = word(0xeb573c)
        for i in range(flag_count):
            put(0x1b311a4 + i * 4, 0x39000000 + i * 16)
        execute('original_event_flag_initialization', 0x5e9750,
                stop=0x5e97ac, thumb=False)
        semaphore_count=word(0xeb5730)
        mapped(0x39002000,semaphore_count*16)
        for i in range(semaphore_count):
            put(0x1b2c290+i*4,0x39002000+i*16)
        execute('original_semaphore_initialization',0x5e1ef4,thumb=False)
        # Exact original ROM property bindings, not guessed model flags.
        for key, dst in ((0x2a6000c, 0x1aa4b4a), (0x2a60016, 0x1aa5e4a)):
            data, meta = property_bytes(backup, key)
            u.mem_write(dst, data)
            events.append(dict(event='original_ROM_property_binding', key=hex(key),
                               destination=hex(dst), source=meta))
        execute('normal_master_load', 0x353d48)
        (out / 'native-master.bin').write_bytes(bytes(u.mem_read(0x165a720, 0xd64)))
        execute('original_SDK_object_constructor', 0x98bcbe, 0x18aee1c)
        execute('original_SDK_binding', 0x98a4b2)
        execute('original_parameter_cache', 0x87318a)
        model = execute('original_model_identifier', 0xb278ca)
        execute('original_model_descriptor', 0xb08e82, model, 0x30007000)
        execute('original_snapshot_object_binding', 0x8ced62)
        execute('original_capture_status_buffers', 0x9c837a)
        execute('original_capture_property_object', 0x80571a, 0x1505098)
        execute('original_capture_configuration_binding', 0x8d0528)
        # Explicit default-mode object input for this constructor isolation.
        # Original publication instructions select the stock .data object;
        # its getters execute normally. The earlier preview/ISP setup is NOT
        # claimed by running this publication slice.
        u.reg_write(R.UC_ARM_REG_R6, 0x196b6b0)
        execute('stock_mode_object_publication_fixture', 0x3cd0f8, stop=0x3cd102)
        # Frame-consumed parameters/pointer graph are formed before task wakeup.
        # Do not expand this ingress check into the remaining system startup.
        execute('capture_snapshot_prefix_before_task_wakeup', 0xb2e140,
                0x30007000, 0, 1, stop=0xb2e7d8)
        (out / 'native-snapshot.bin').write_bytes(bytes(u.mem_read(0x172fe50, 0xd64)))
        # Original caller publishes BOTH parameter views in this order.
        u.reg_write(R.UC_ARM_REG_R10, 0x173efe8)
        execute('original_parameter_view_pair', 0x992826, stop=0x992832)
        meta = json.loads((bundle / 'report.private.json').read_text())
        u.mem_write(0x2700000, (bundle / 'fixed-code.bin').read_bytes())
        for dst, src, length in meta['initialized_state_copies']:
            u.mem_write(dst, cp[src:src + length])
        data_src, data_length = meta['region']['source_data']
        u.mem_write(0x2a80000, cp[data_src:data_src + data_length])
        # Existing controller enabled input; actual menu/enable/startup is not
        # claimed. Let the native parameter hook determine Frame ownership.
        put(meta['state'] + 16, 1)
        put(meta['state'] + 52, 1)
        execute('original_input_holder_pool_constructor', BASE + 0xa0195a)
        execute('original_holder_pool_constructor', BASE + 0xa09cce)
        execute('original_stage_descriptor_constructor', BASE + 0xa0c46a)
        execute('original_holder_pool_and_pipeline_constructor', BASE + 0xa08e2c)
        execute('original_pipeline_metadata_constructor_prefix', BASE + 0xa2160a,
                stop=BASE + 0xa219ba)
        execute('original_capture_context_constructor', BASE + 0xa05d8e)
        execute('original_capture_task_object_constructor', BASE + 0xa09a8e, 0x1a3aae0)
        execute('original_Caif_control_pool_constructor',0xb0b30a)
        execute('original_buffer_preparation_state', 0xb0f400)
        execute('original_buffer_preparation_Task135', 0xb0f5c6)
        # Use the original static message-buffer descriptors and initializer.
        for i in range(90):
            _, maximum, length, address = struct.unpack_from('<4I', cp, 0xeb12b8 - BASE + i * 16)
            mapped(address, length)
        execute('original_static_MBF_initializer', BASE + 0x4e4280, thumb=False)
        controller_meta=json.loads((bundle/'controller/feature.private.json').read_text())
        with (bundle/'controller/precapture-control.elf').open('rb') as stream:
            elf=ELFFile(stream)
            symbols={s.name:s['st_value']-controller_meta['ELF_code_origin']+0x2700400
                     for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_value']}
        # The existing owner job carries the requested duration to Task136.
        # Let its real callback configure the native empty queue, rather than
        # hand-writing queue policy/limit. Full S1 enable is still not claimed.
        execute('existing_retention_configuration_enqueue',
                symbols['precapture_target_retention_enqueue'],1,500,thumb=False)
        worker('native_Task136_retention_configuration',native_workers[136])
        events.append(dict(event='native_retention_configuration_readback',
                           policy=word(0x1a45c70+20),limit=word(0x1a45c70+24),
                           owner_lease=[word(meta['state']+80+i*4) for i in range(4)]))
        u.reg_write(R.UC_ARM_REG_CPSR, 0x13)
        # Actual native parameter publisher used with request kind13. Its
        # inputs are request arguments, never edits to a constructed Frame.
        execute('original_precapture_parameter_request13', 0xb21be0, 0, 0, 13, 0)
        # B21BE0 already installs the native request's default delegate via
        # B0DE6E. Ordinary4BFAD6 registers kind4 in cache+10, which475858
        # copies into Frame5C10; that is not a precapture-only completion.
        # Keep the original request publication intact.
        # Original backing-to-free-list setup, same native pool as cleanup.
        put(POOL + 0xc, 0x1234)
        put(MANAGER, 2, 0x1234, 0x1235)
        put(STACK + 0x8000 + 0x28, 12 * 0x67b8)
        u.reg_write(R.UC_ARM_REG_R9, POOL)
        u.reg_write(R.UC_ARM_REG_R8, 12)
        execute('native_Frame_pool_postmapping', 0x479600, ARENA, stop=0x479652)
        put(POOL + 0x18 + 0xc, 0x1235)
        put(STACK + 0x8000 + 0x28, 64 * 16)
        u.reg_write(R.UC_ARM_REG_R9, POOL + 0x18)
        u.reg_write(R.UC_ARM_REG_R8, 64)
        execute('native_auxiliary_pool_postmapping', 0x479860, 0, 0x38100000, stop=0x47989e)
        execute('original_full_Frame_producer_through_holder', 0x4750e8, 0,
                stop=0x4753f6)
        frame = u.reg_read(R.UC_ARM_REG_R6)
        holder = u.reg_read(R.UC_ARM_REG_R0)
        assert ARENA <= frame < ARENA + 12 * 0x67b8, hex(frame)
        (out / 'native-frame.bin').write_bytes(bytes(u.mem_read(frame, 0x67b8)))
        assert word(holder) == frame
        assert u.mem_read(holder + 0x26, 1)[0] == 1
        execute('original_producer_select_and_enqueue', 0x4753f6,
                stop=0x475434, sp=u.reg_read(R.UC_ARM_REG_SP))
        execute('original_producer_parameter_release_and_return',0x475434,
                sp=u.reg_read(R.UC_ARM_REG_SP))
        for step in range(16):
            ready = [w for w in native_workers.values()
                     if word(0x1b2f8cc + (w[1]-1)*40 + 0x24)]
            if not ready:
                break
            task, box, owner, stack = ready[0]
            events.append(dict(actor='RTOS_queued_task_dispatch', task=task, box=box,
                               owner=hex(owner), step=step))
            worker('native_Task'+str(task)+'_producer_pipeline',ready[0])
        (out / 'prepared-frame.bin').write_bytes(bytes(u.mem_read(frame, 0x67b8)))
        report = dict(events=events, frame=hex(frame), reference_count=word(frame + 4),
                      original_Frame_factory_executed=True, manual_Frame_bytes=False,
                      original_holder_factory_executed=True, holder=hex(holder),
                      native_request_kind13_publisher=True,
                      original_full_producer_returned=True,
                      native_producer_frames=native_frames,
                      RAW_handle=hex(word(frame+0x5adc)),
                      timestamp=word(frame+0xb98),Frame938=hex(word(frame+0x938)),
                      retention_count=word(0x1a45c70+12),
                      MBF_pending={str(i):word(0x1b2f8cc+(i-1)*40+0x24) for i in(55,56,57,58)},
                      discovered_worker_pending={str(w[0]):word(0x1b2f8cc+(w[1]-1)*40+0x24)
                                                 for w in native_workers.values()},
                      control_D009_owner_is_constructed_fixture=True,
                      original_DMM_recipient_executed=resource_seed_loaded,
                      default_controller_enable_is_fixture=True,
                      result_scope='NATIVE_SOFTWARE_INGRESS_ONLY',
                      normal_enable_and_full_sensor_startup_proven=False,
                      camera_IO=False, sensor_pixels=False, point1_complete=False)
        (out / 'report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
        return report
    except Exception:
        observed=[]
        for produced in native_frames:
            address=int(produced['address'],16)
            observed.append(dict(frame=hex(address),
                fields={hex(off):hex(word(address+off)) for off in
                        (4,0x208,0x210,0x938,0xb98,0x5a9c,0x5aa0,0x5adc,0x5c10,0x617c,0x66e8)},
                native_first=u.mem_read(address+0xbca,1)[0]))
            (out/('boundary-frame-'+hex(address)+'.bin')).write_bytes(
                bytes(u.mem_read(address,0x67b8)))
        report = dict(stage=stage, PC=hex(u.reg_read(R.UC_ARM_REG_PC)),
                      LR=hex(u.reg_read(R.UC_ARM_REG_LR)),
                      registers=[hex(u.reg_read(r)) for r in regs],
                      history=list(history), events=events, traceback=traceback.format_exc(),
                      Frame_pool_free=word(POOL + 8), lock36=hex(word(CONTEXT + 0x1000)),
                      task_critical=word(CONTEXT + 0x10),
                      native_service_boundary=boundary,
                      native_producer_frames=native_frames,
                      boundary_frames=observed,
                      native_retention_queue=[word(0x1a45c70+i*4) for i in range(8)],
                      discovered_worker_pending={str(w[0]):word(0x1b2f8cc+(w[1]-1)*40+0x24)
                                                 for w in native_workers.values()},
                      result_scope='NATIVE_PIPELINE_FRONTIER',camera_IO=False,
                      sensor_pixels=False,production_changes=False,
                      manual_Frame_bytes=False, point1_complete=False)
        (out / 'failure.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path, default=TASK_ROOT / 'fixed-resident-04')
    parser.add_argument('--stock', type=Path,
                        default=Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/CX89700_ALLLANG.bin'))
    parser.add_argument('--output', type=Path, required=True)
    a = parser.parse_args()
    result = trace(a.bundle, a.stock, a.output)
    print(json.dumps({k: v for k, v in result.items() if k != 'events'}, indent=2))
