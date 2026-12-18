"""Counts and owned snapshot offsets for6 native custom slots plus appended slots."""
def align(value,size):return (value+size-1)&~(size-1)


class LookLayout:
    families=11
    original_models=18
    original_menu_items=19
    original_attributes=0x379d
    undefined_attribute=0x379e

    def __init__(self,slots=7):
        if type(slots)is not int or not 7<=slots<=18:raise ValueError('Choose7..18 custom slots')
        self.slots=slots;self.extras=slots-6;self.fields=self.extras*self.families
        self.models=self.original_models+self.extras
        self.menu_items=self.original_menu_items+self.extras
        self.attribute_count=self.original_attributes+self.fields+1
        self.maximum_attribute=self.attribute_count-1
        self.value_bytes=self.fields*4
        self.descriptor_offset=align(self.value_bytes,16)
        self.snapshot_bytes=align(self.descriptor_offset+self.fields*40,512)
        self.mask_stack_growth=align(self.attribute_count,16)-align(self.original_attributes,16)

    def attribute(self,field):return self.original_attributes+field+(field!=0)
    def field(self,extra,family):return extra*self.families+family
    def label(self,extra):return 0x0200ab32+extra
    def menu_value(self,extra):return 0x1532+extra

    def normalize(self,index,otherwise='old',*,first=18,scale=1):
        """X17 holds an extra index; X16 is scratch. Caller retains NZCV."""
        width=index[0];r=width+'17';s=width+'16';begin=first*scale
        lines=[f'sub {r},{index},#{begin}',f'cmp {r},#{(self.extras-1)*scale}',f'b.hi @{otherwise}']
        if scale!=1:
            lines += [f'mov {s},#{scale}',f'udiv {s},{r},{s}',
                f'add {r},{s},{s},lsl #1',f'lsl {r},{r},#3',f'add {r},{r},#{begin}',
                f'cmp {r},{index}',f'b.ne @{otherwise}',f'mov {r},{s}']
        return lines

    def live_read(self,ptr,base,destination,*,descriptor=False):
        stride=self.families*(40 if descriptor else 4)
        return [f'mov x16,#{stride}','mul x17,x17,x16',*ptr('x16',base),
            f'add {destination},x16,x17'if descriptor else f'ldr {destination},[x16,x17]']

    def mask_instruction(self,instruction):
        if instruction=='mov x2,#0x379d':return f'mov x2,#{self.attribute_count}'
        prefix,value=instruction.rsplit('#',1)
        if prefix not in ('sub sp,sp,','add sp,sp,'):raise ValueError(instruction)
        return prefix+'#'+hex(int(value,0)+self.mask_stack_growth)
