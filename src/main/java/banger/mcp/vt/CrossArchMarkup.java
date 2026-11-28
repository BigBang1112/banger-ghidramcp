package banger.mcp.vt;

import java.util.ArrayList;
import java.util.List;

import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.function.FunctionRenameOption;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/**
 * Signature and data type markup between programs of different architectures. Ghidra's own
 * markup copies the source's types with their source layout (a 64-bit struct stays 64-bit in
 * the 32-bit program); here every type goes through {@link TypePorter} first, and the
 * destination keeps its calling convention. Must run inside a destination transaction.
 */
public final class CrossArchMarkup {

	private final TypePorter porter;
	private final Program src;
	private final Program dst;

	public CrossArchMarkup(Program src, Program dst) {
		this.src = src;
		this.dst = dst;
		this.porter = new TypePorter(src, dst, false);
	}

	public TypePorter porter() {
		return porter;
	}

	/** Replaces the destination function's signature with the source's, types ported. */
	public void signature(VTAssociation a) {
		Function sf = src.getFunctionManager().getFunctionAt(a.getSourceAddress());
		Function df = dst.getFunctionManager().getFunctionAt(a.getDestinationAddress());
		if (sf == null || df == null) {
			throw new IllegalStateException("not a function match");
		}
		FunctionDefinitionDataType from = new FunctionDefinitionDataType(sf, true);
		FunctionDefinitionDataType to =
			new FunctionDefinitionDataType(df.getName(), dst.getDataTypeManager());
		to.setReturnType(porter.portType(from.getReturnType()));
		List<ParameterDefinition> params = new ArrayList<>();
		for (ParameterDefinition p : from.getArguments()) {
			params.add(new ParameterDefinitionImpl(p.getName(), porter.portType(p.getDataType()),
				p.getComment()));
		}
		to.setArguments(params.toArray(ParameterDefinition[]::new));
		to.setVarArgs(from.hasVarArgs());
		to.setNoReturn(from.hasNoReturn());
		ApplyFunctionSignatureCmd cmd = new ApplyFunctionSignatureCmd(df.getEntryPoint(), to,
			sf.getSignatureSource(), true, false, DataTypeConflictHandler.DEFAULT_HANDLER,
			FunctionRenameOption.NO_CHANGE);
		if (!cmd.applyTo(dst, TaskMonitor.DUMMY)) {
			throw new IllegalStateException(cmd.getStatusMsg());
		}
	}

	/** Applies the source data's type, ported, where the destination has no conflicting data. */
	public void dataType(VTAssociation a) throws Exception {
		Data sd = src.getListing().getDataAt(a.getSourceAddress());
		if (sd == null) {
			throw new IllegalStateException("no data at the source address");
		}
		DataType t = porter.portType(sd.getDataType());
		DataUtilities.createData(dst, a.getDestinationAddress(), t, -1,
			ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
	}
}
