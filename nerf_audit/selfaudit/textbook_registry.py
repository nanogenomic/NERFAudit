"""Curated registry of textbook mathematical, numerical, and ML primitives.

Used by the Anti-Rebranding Novelty Gate (`nerf_audit.selfaudit.novelty_gate`) to map
code idioms and prose descriptions onto established literature with exact
citations, years, search seeds, and required stripped-baseline ablations.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, Dict, List, Pattern, Tuple

TEXTBOOK_PRIMITIVES: List[Dict[str, Any]] = [
    {
        "id": "cayley_transform",
        "canonical_name": "Cayley Transform",
        "citation": "Cayley (1846), Sur quelques proprietes des determinants gauches",
        "year": 1846,
        "domain": "lie_groups_linear_algebra",
        "code_patterns": [
            r"\b(?:associative_)?cayley\w*",
            r"\(\s*1(?:\.0)?\s*-\s*\w+\s*\)\s*/\s*\(\s*1(?:\.0)?\s*\+\s*\w+\s*\)",
            r"\(\s*I\s*-\s*0\.5\s*\*\s*A",
            r"c_rot\s*=.*inv_den",
        ],
        "prose_aliases": [
            r"\bcayley\s+transform\b",
            r"\bcayley[- ]skew\b",
            r"\bcayley\s+orthogonal\b",
            r"\(I\s*-\s*0\.5\*?A\)\^\{?-1\}?",
        ],
        "search_seeds": [
            "Cayley transform skew-symmetric orthogonal matrix",
            "Cayley parameterization orthogonal RNN state transition",
        ],
        "required_stripped_baseline": "Unconstrained linear transition or standard Givens/Householder orthogonal matrix without Cayley parameterization",
    },
    {
        "id": "anderson_acceleration",
        "canonical_name": "Anderson Acceleration (DIIS / Pulay Mixing)",
        "citation": "Anderson (1965), Iterative procedures for nonlinear integral equations; Walker & Ni (2011), SIAM J. Numer. Anal.",
        "year": 1965,
        "domain": "numerical_fixed_point",
        "code_patterns": [
            r"\banderson\w*",
            r"hist_r\.append\(",
            r"torch\.linalg\.solve\(\s*gram\s*\+",
            r"f_mix\s*-\s*\(1\.0\s*-\s*beta",
        ],
        "prose_aliases": [
            r"\banderson\s+acceleration\b",
            r"\banderson[- ]`?m",
            r"\bDIIS\b",
            r"\bPulay\s+mixing\b",
            r"Walker\s*(?:&|and)\s*Ni",
        ],
        "search_seeds": [
            "Anderson acceleration fixed point iteration Walker Ni",
            "Pulay DIIS Krylov fixed point mixing",
        ],
        "required_stripped_baseline": "Plain Picard fixed-point iteration and simple damped iteration (z_{k+1} = (1-beta)z_k + beta F(z_k))",
    },
    {
        "id": "moreau_yosida_proximal",
        "canonical_name": "Moreau-Yosida Proximal Operator / Envelope",
        "citation": "Moreau (1965), Proximite et dualite dans un espace hilbertien; Yosida (1966)",
        "year": 1965,
        "domain": "convex_optimization",
        "code_patterns": [
            r"\bmoreau\w*",
            r"\bproximal_(?:step|op|map)\b",
            r"torch\.relu\(\s*self\.r_clash\s*-",
        ],
        "prose_aliases": [
            r"\bmoreau[- ]yosida\b",
            r"\bmoreau\s+(?:wall|barrier|envelope|prox|jump)\b",
            r"\bproximal\s+operator\b",
        ],
        "search_seeds": [
            "Moreau-Yosida proximal operator regularization",
            "soft hinge repulsive steric penalty proximal projection",
        ],
        "required_stripped_baseline": "Standard soft quadratic hinge penalty / gradient descent step without Moreau envelope branding",
    },
    {
        "id": "rattle_shake_constraints",
        "canonical_name": "SHAKE / RATTLE Holonomic Constraint Projection",
        "citation": "Ryckaert, Ciccotti & Berendsen (1977) SHAKE; Andersen (1983) RATTLE, J. Comput. Phys.",
        "year": 1983,
        "domain": "molecular_dynamics",
        "code_patterns": [
            r"\b_?rattle\w*",
            r"\bshake_constraint\w*",
            r"\(L\s*-\s*self\.bond_len\)\s*\*\s*v\s*/",
        ],
        "prose_aliases": [
            r"\bRATTLE\b",
            r"\bSHAKE\b",
            r"Andersen\s+1983",
            r"holonomic\s+(?:bond\s+)?constraint\s+projection",
        ],
        "search_seeds": [
            "RATTLE SHAKE molecular dynamics bond length constraint projection",
            "Andersen 1983 RATTLE velocity Verlet constraints",
        ],
        "required_stripped_baseline": "Standard SHAKE/RATTLE iterative bond-length projection or harmonic bond spring penalty",
    },
    {
        "id": "floyd_warshall_tropical_closure",
        "canonical_name": "Floyd-Warshall / Tropical (Min-Plus) Metric Closure",
        "citation": "Floyd (1962), Warshall (1962); Cuninghame-Green (1979), Minimax Algebra",
        "year": 1962,
        "domain": "graph_algorithms_tropical_algebra",
        "code_patterns": [
            r"D_A\.unsqueeze\(-1\)\s*\+\s*D\.unsqueeze\(1\)",
            r"torch\.min\([^)]*dim\s*=\s*2[^)]*\)\.values",
            r"receptor_(?:upper|lower)_closure",
            r"\btropical_?(?:closure|metric|semiring)\w*",
        ],
        "prose_aliases": [
            r"\bfloyd[- ]warshall\b",
            r"\bmin[- ]plus\b",
            r"\btropical\s+(?:semiring|metric|closure|triangle)\b",
            r"Cuninghame[- ]Green",
        ],
        "search_seeds": [
            "Floyd-Warshall min-plus tropical semiring shortest path closure",
            "distance geometry triangle inequality tightening Floyd Warshall",
        ],
        "required_stripped_baseline": "Standard 1-step Floyd-Warshall triangle-inequality tightening without tropical semiring rebranding",
    },
    {
        "id": "hillis_steele_blelloch_scan",
        "canonical_name": "Hillis-Steele / Blelloch Associative Parallel Prefix Scan",
        "citation": "Hillis & Steele (1986), Commun. ACM; Blelloch (1990), Prefix Sums and Their Applications",
        "year": 1986,
        "domain": "parallel_algorithms",
        "code_patterns": [
            r"stride\s*\*=\s*2",
            r"a00\[:, :-stride",
            r"associative_cayley_scan",
            r"\b(?:hillis_steele|blelloch|parallel_prefix_scan)\b",
        ],
        "prose_aliases": [
            r"\bhillis[- ]steele\b",
            r"\bblelloch\b",
            r"\bassociative\s+(?:parallel\s+)?prefix\s+scan\b",
        ],
        "search_seeds": [
            "Hillis-Steele Blelloch parallel prefix scan associative recurrence",
            "parallel scan 2x2 linear recurrence O(log L)",
        ],
        "required_stripped_baseline": "Sequential loop scan or standard associative matrix-vector prefix scan",
    },
    {
        "id": "bch_ecc",
        "canonical_name": "BCH Error-Correcting Code",
        "citation": "Hocquenghem (1959); Bose & Ray-Chaudhuri (1960), Information and Control",
        "year": 1960,
        "domain": "coding_theory",
        "code_patterns": [
            r"\bg_bch\b",
            r"\bh_bch\b",
            r"\bbch1575\b",
            r"syndrome_table",
            r"\bcw_bch\b",
        ],
        "prose_aliases": [
            r"\bBCH\s*\(\s*15\s*,\s*7\s*,\s*5\s*\)",
            r"\bBCH\s+(?:code|syndrome|ECC)\b",
            r"Bose[- ]Ray[- ]Chaudhuri",
        ],
        "search_seeds": [
            "BCH (15,7,5) error correcting code syndrome decoding",
            "Bose Ray-Chaudhuri Hocquenghem cyclic code",
        ],
        "required_stripped_baseline": "Uncoded routing bits or parity-check / repetition code baseline",
    },
    {
        "id": "hamming_ecc",
        "canonical_name": "Hamming (7,4,3) Error-Correcting Code",
        "citation": "Hamming (1950), Error detecting and error correcting codes, Bell Syst. Tech. J.",
        "year": 1950,
        "domain": "coding_theory",
        "code_patterns": [
            r"\bg_ham\b",
            r"\bh_ham\b",
            r"\bhamming743\b",
            r"\bham_lut\b",
        ],
        "prose_aliases": [
            r"\bHamming\s*\(\s*7\s*,\s*4\s*,\s*3\s*\)",
            r"\bHamming\s+(?:code|syndrome|ECC)\b",
        ],
        "search_seeds": [
            "Hamming (7,4,3) linear block code syndrome lookup",
        ],
        "required_stripped_baseline": "Uncoded bit transmission or single-parity check bit",
    },
    {
        "id": "gower_zca_whitening",
        "canonical_name": "Gower Double-Centering & ZCA / Tikhonov Whitening",
        "citation": "Gower (1966), Biometrika; Bell & Sejnowski (1997), Vision Research",
        "year": 1966,
        "domain": "multivariate_statistics",
        "code_patterns": [
            r"\bzca_?whiten\w*",
            r"\bdouble_center\w*",
            r"row_mean\s*\+\s*col_mean\s*-\s*grand_mean",
        ],
        "prose_aliases": [
            r"\bgower\s+double[- ]centering\b",
            r"\bZCA[- ]whiten\w*",
            r"\btikhonov\s+whiten\w*",
            r"\bBell[- ]Sejnowski\b",
        ],
        "search_seeds": [
            "Gower double centering Gram matrix distance matrix",
            "ZCA Mahalanobis whitening Tikhonov regularization",
        ],
        "required_stripped_baseline": "Standard feature centering / unit-variance standardization without ZCA whitening",
    },
    {
        "id": "pade_approximant",
        "canonical_name": "Pade Rational Approximant",
        "citation": "Pade (1892), Sur la representation approchee d'une fonction par des fractions rationnelles",
        "year": 1892,
        "domain": "numerical_analysis",
        "code_patterns": [
            r"\bpade\w*",
            r"rational_pow10",
            r"120\.0\s*\+\s*60\.0\s*\*\s*z\s*\+\s*12\.0\s*\*\s*z2",
        ],
        "prose_aliases": [
            r"\bpade(?:-\[\d+/\d+\])?\b",
            r"\brational\s+(?:exponential|logarithm|approximant)\b",
        ],
        "search_seeds": [
            "Pade [3/3] rational approximation exponential function",
        ],
        "required_stripped_baseline": "Direct IEEE-754 exp()/pow() or Taylor polynomial approximation",
    },
    {
        "id": "sinkhorn_knopp_ot",
        "canonical_name": "Sinkhorn-Knopp Matrix Scaling / Entropic Optimal Transport",
        "citation": "Sinkhorn & Knopp (1967); Cuturi (2013), Sinkhorn Distances, NeurIPS",
        "year": 1964,
        "domain": "optimal_transport",
        "code_patterns": [
            r"\bsinkhorn\w*",
            r"logsumexp\([^)]*dim\s*=\s*-1.*logsumexp\([^)]*dim\s*=\s*-2",
        ],
        "prose_aliases": [
            r"\bsinkhorn[- ]knopp\b",
            r"\bsinkhorn\s+(?:distance|scaling|transport|iteration)\b",
            r"\bentropic\s+optimal\s+transport\b",
            r"Cuturi\s+2013",
        ],
        "search_seeds": [
            "Sinkhorn-Knopp iterative scaling optimal transport Cuturi",
        ],
        "required_stripped_baseline": "Greedy nearest-neighbor assignment or single-step softmax normalization",
    },
    {
        "id": "lora_controlnet_zero_init",
        "canonical_name": "LoRA / ControlNet Zero-Init Residual Adapter",
        "citation": "Hu et al. (2021), LoRA (arXiv:2106.09685); Zhang et al. (2023), ControlNet",
        "year": 2021,
        "domain": "deep_learning_adapters",
        "code_patterns": [
            r"\balpha_0\b",
            r"zero_init_projection_pair",
            r"AsymmetricNonZeroJacobianGate",
            r"register_buffer\(\s*[\"']alpha_0[\"']",
            r"w0\s*=\s*torch\.zeros\(",
        ],
        "prose_aliases": [
            r"\balpha_0\s*>\s*0\b",
            r"\bW_0\s*==?\s*0\b",
            r"\bzero[- ]init(?:ialized)?\s+(?:output\s+)?(?:projection|residual|adapter|conv)\b",
            r"\bLoRA\b",
            r"\bControlNet\b",
        ],
        "search_seeds": [
            "LoRA zero initialized B matrix alpha scaling Hu 2021",
            "ControlNet zero convolution identity initialization Zhang 2023",
        ],
        "required_stripped_baseline": "Standard LoRA / ControlNet zero-initialized residual branch (y = x + alpha * W_out @ h with W_out = 0)",
    },
    {
        "id": "cayley_menger_determinant",
        "canonical_name": "Cayley-Menger Determinant / Signed Simplex Volume",
        "citation": "Cayley (1841), On a theorem in the geometry of position; Menger (1928)",
        "year": 1841,
        "domain": "distance_geometry",
        "code_patterns": [
            r"\bcayley_menger\w*",
            r"_det3\(",
            r"_cofactor3\(",
            r"v_chiral_cb",
        ],
        "prose_aliases": [
            r"\bcayley[- ]menger\b",
            r"\bsigned\s+tetrahedral\s+(?:chiral\s+)?volume\b",
        ],
        "search_seeds": [
            "Cayley-Menger determinant Euclidean distance geometry simplex volume",
        ],
        "required_stripped_baseline": "Standard pairwise distance residuals or standard 3x3 cross/dot scalar triple product",
    },
    {
        "id": "swar_wegner_popcount",
        "canonical_name": "SWAR / Wegner Bit-Parallel Population Count",
        "citation": "Wegner (1960), A technique for counting ones in a binary computer; Warren (2002) Hacker's Delight",
        "year": 1960,
        "domain": "bit_manipulation",
        "code_patterns": [
            r"0x5555555555555555",
            r"0x3333333333333333",
            r"0x0[Ff]0[Ff]0[Ff]0[Ff]0[Ff]0[Ff]0[Ff]0[Ff]",
            r"_?swar_popcount\w*",
        ],
        "prose_aliases": [
            r"\bSWAR\b.*\bpopcount\b",
            r"\bpopcount\b",
            r"\bWegner\s+1960\b",
            r"\bXOR\+POPC\b",
        ],
        "search_seeds": [
            "SWAR bit-parallel popcount Wegner 1960 Hamming distance",
        ],
        "required_stripped_baseline": "Native hardware popcount / int.bit_count() or dense dot-product baseline",
    },
    {
        "id": "lloyd_kmeans_capacity_dual",
        "canonical_name": "Lloyd k-Means & Capacity-Constrained Dual Ascent",
        "citation": "Lloyd (1957/1982), Least squares quantization in PCM; Banerjee et al. / Asano et al. (2020)",
        "year": 1957,
        "domain": "clustering_quantization",
        "code_patterns": [
            r"\bcentroids\b.*torch\.argmin\(",
            r"occ\.scatter_add_\(",
            r"c_sum\.index_add_\(",
            r"capacity[-_]dual",
        ],
        "prose_aliases": [
            r"\blloyd\s+(?:quantization|algorithm|k-means)\b",
            r"\bcapacity[- ]dual\b",
            r"\bcapacity[- ]constrained\s+(?:k-means|clustering)\b",
            r"\bstarved\s+centroids\b",
        ],
        "search_seeds": [
            "Lloyd k-means clustering capacity-constrained dual ascent balanced Voronoi",
        ],
        "required_stripped_baseline": "Unconstrained Lloyd k-means (without dual bias) and Sinkhorn-Knopp balanced assignment",
    },
    {
        "id": "newton_schulz_polar_express",
        "canonical_name": "Newton-Schulz / Polar Express Matrix Orthogonalization",
        "citation": "Higham (2008), Functions of Matrices; Jordan et al. (2024) Muon / Polar Express",
        "year": 2008,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"\bnewton_schulz\w*",
            r"\bpolar_express\w*",
            r"zeropower_via_newtonschulz",
            r"3\.0\s*\*\s*\w+\s*-\s*\w+\s*@\s*\w+\.T\s*@\s*\w+",
        ],
        "prose_aliases": [
            r"\bnewton[- ]schulz\b",
            r"\bpolar\s+express\b",
            r"\bMuon\s+orthogonalization\b",
        ],
        "search_seeds": [
            "Newton-Schulz iteration matrix sign polar decomposition Higham",
        ],
        "required_stripped_baseline": "Exact SVD polar factor (U @ V^T) or unorthogonalized gradient update",
    },
    {
        "id": "henderson_hasselbalch",
        "canonical_name": "Henderson-Hasselbalch Acid-Base Titration Equation",
        "citation": "Henderson (1908), Am. J. Physiol.; Hasselbalch (1917)",
        "year": 1908,
        "domain": "physical_chemistry",
        "code_patterns": [
            r"\bion_pka\b",
            r"\bcompute_dynamic_charges\b",
            r"1\.0\s*/\s*\(\s*1\.0\s*\+\s*ratio\s*\)",
            r"\bpka\b.*\bph\b",
        ],
        "prose_aliases": [
            r"\bhenderson[- ]hasselbalch\b",
            r"\bpH\s+titration\b",
        ],
        "search_seeds": [
            "Henderson-Hasselbalch equation protein residue charge pKa titration",
        ],
        "required_stripped_baseline": "Static fixed residue formal charges at pH 7.0",
    },
    {
        "id": "engh_huber_bond_geometry",
        "canonical_name": "Engh-Huber Peptide Bond Geometry Parameters",
        "citation": "Engh & Huber (1991), Accurate bond and angle parameters for X-ray protein structure refinement, Acta Cryst. A",
        "year": 1991,
        "domain": "structural_biology",
        "code_patterns": [
            r"1\.458",
            r"1\.525",
            r"1\.231",
            r"3\.8038",
        ],
        "prose_aliases": [
            r"\bengh[- ]huber\b",
            r"111\.2\s*deg",
        ],
        "search_seeds": [
            "Engh Huber 1991 peptide backbone bond lengths angles",
        ],
        "required_stripped_baseline": "Idealized fixed backbone bond lengths without custom coordinate-frame claims",
    },
    {
        "id": "hodge_laplacian_spectral",
        "canonical_name": "Hodge / Graph Laplacian Spectral Decomposition",
        "citation": "Hodge (1941); Eckmann (1944); Lim (2020), Hodge Laplacians on Graphs, SIAM Rev.",
        "year": 1941,
        "domain": "algebraic_topology_spectral",
        "code_patterns": [
            r"\bhodge_(?:antisym|curl|laplacian|m)\w*",
            r"0\.5\s*\*\s*\(\s*\w+\s*-\s*\w+\.t\(\)\s*\)",
        ],
        "prose_aliases": [
            r"\bhodge\s+(?:1-)?laplacian\b",
            r"\bhodge\s+(?:decomposition|curl)\b",
            r"\bspectral\s+(?:graph\s+)?laplacian\b",
        ],
        "search_seeds": [
            "Hodge 1-Laplacian discrete exterior calculus antisymmetric curl",
        ],
        "required_stripped_baseline": "Standard symmetric linear projection / undirected graph Laplacian without Hodge curl channel",
    },
    {
        "id": "clifford_haar_random_projection",
        "canonical_name": "Clifford / Haar Random Orthogonal Projections",
        "citation": "Diaconis & Shahshahani (1987); Johnson & Lindenstrauss (1984); Gottesman (1998)",
        "year": 1984,
        "domain": "random_projections",
        "code_patterns": [
            r"control_mode\s*=\s*[\"']clifford[\"']",
            r"\bhaar_proj\w*",
            r"\bclifford_codebook\b",
        ],
        "prose_aliases": [
            r"\bclifford\s+(?:codebook|random|control)\b",
            r"\bHaar\s+random\s+(?:projection|orthogonal)\b",
            r"Johnson[- ]Lindenstrauss",
        ],
        "search_seeds": [
            "Haar random orthogonal projection Johnson Lindenstrauss Clifford baseline",
        ],
        "required_stripped_baseline": "Standard Gaussian / Haar random orthogonal matrix baseline",
    },
    {
        "id": "lipschitz_cummin_envelope",
        "canonical_name": "Lipschitz Prefix/Suffix Cummin Envelope (1D Infimal Convolution)",
        "citation": "Rockafellar (1970) Convex Analysis; Felzenszwalb & Huttenlocher (2012) Distance Transforms",
        "year": 1970,
        "domain": "convex_analysis",
        "code_patterns": [
            r"torch\.cummin\(",
            r"chain_infimal_closure",
        ],
        "prose_aliases": [
            r"\binfimal\s+convolution\b",
            r"\bLipschitz\s+(?:envelope|minorant)\b",
            r"\bprefix\s+cummin\b",
        ],
        "search_seeds": [
            "1D infimal convolution Lipschitz envelope cummin distance transform",
        ],
        "required_stripped_baseline": "Iterative pairwise edge relaxation or standard 1D chain smoothing",
    },
    {
        "id": "hard_sigmoid_early_exit_act",
        "canonical_name": "Hard-Sigmoid Adaptive Computation Time (ACT) Early Exit",
        "citation": "Graves (2016), Adaptive Computation Time for Recurrent Neural Networks (arXiv:1603.08983)",
        "year": 2016,
        "domain": "adaptive_compute",
        "code_patterns": [
            r"_zero_exp_hard_sigmoid",
            r"ZeroExpHardSigmoidGate",
            r"torch\.clamp\(\s*0\.2\s*\*\s*\w+\s*\+\s*0\.5\s*,\s*0\.0\s*,\s*1\.0\s*\)",
            r"\bt_adapt\b",
        ],
        "prose_aliases": [
            r"\badaptive\s+(?:depth|computation\s+time)\s+halting\b",
            r"\bhard[- ]?sigmoid\s+(?:gate|halting|early\s+exit)\b",
            r"Graves\s+2016",
        ],
        "search_seeds": [
            "Adaptive Computation Time Graves 2016 early exit Transformer depth halting",
        ],
        "required_stripped_baseline": "Uniform fixed depth (T=3) and standard learned linear threshold early-exit gate",
    },
    {
        "id": "kronecker_kfac_soap",
        "canonical_name": "Kronecker-Factored Preconditioning (K-FAC / Shampoo / SOAP)",
        "citation": "Martens & Grosse (2015), K-FAC (ICML); Gupta et al. (2018) Shampoo; Vyas et al. (2024) SOAP",
        "year": 2015,
        "domain": "second_order_optimization",
        "code_patterns": [
            r"\bkfac\b",
            r"\bkronecker_(?:precond|factor)\w*",
            r"\bsoap_optim\w*",
            r"torch\.kron\(",
        ],
        "prose_aliases": [
            r"\bK-FAC\b",
            r"\bKronecker[- ]factored\b",
            r"\bSOAP\b.*\bprecondition",
            r"\bShampoo\b.*\bprecondition",
        ],
        "search_seeds": [
            "K-FAC Kronecker-factored approximate curvature SOAP Shampoo preconditioner",
        ],
        "required_stripped_baseline": "Diagonal AdamW / RMSProp preconditioning without Kronecker factors",
    },
    {
        "id": "woodbury_matrix_identity",
        "canonical_name": "Woodbury / Sherman-Morrison Matrix Inversion Identity",
        "citation": "Woodbury (1950), Inverting modified matrices; Sherman & Morrison (1950)",
        "year": 1950,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"\bwoodbury\w*",
            r"\bsherman_morrison\w*",
        ],
        "prose_aliases": [
            r"\bwoodbury\s+(?:matrix\s+)?identity\b",
            r"\bsherman[- ]morrison\b",
        ],
        "search_seeds": [
            "Woodbury matrix identity Sherman Morrison low rank inverse update",
        ],
        "required_stripped_baseline": "Direct dense Cholesky/LU solve of the unmodified system",
    },
    {
        "id": "product_key_memory",
        "canonical_name": "Product-Key Memory (PKM)",
        "citation": "Lample et al. (2019), Large Memory Layers with Product Keys (NeurIPS)",
        "year": 2019,
        "domain": "neural_memory",
        "code_patterns": [
            r"\bproduct_key\w*",
            r"\bpkm_(?:layer|mem|keys)\w*",
        ],
        "prose_aliases": [
            r"\bproduct[- ]key\s+memory\b",
            r"Lample\s+(?:et\s+al\.?\s+)?2019",
        ],
        "search_seeds": [
            "Large Memory Layers with Product Keys Lample 2019",
        ],
        "required_stripped_baseline": "Standard FFN / flat key-value lookup without Cartesian product keys",
    },
    {
        "id": "hypernetworks",
        "canonical_name": "HyperNetworks (Weight-Generating Networks)",
        "citation": "Ha, Dai & Le (2016), HyperNetworks (ICLR 2017, arXiv:1609.09106)",
        "year": 2016,
        "domain": "meta_learning_architecture",
        "code_patterns": [
            r"\bhypernet(?:work)?\w*",
        ],
        "prose_aliases": [
            r"\bhypernetwork\w*\b",
            r"Ha\s+(?:et\s+al\.?\s+)?2016",
        ],
        "search_seeds": [
            "HyperNetworks Ha Dai Le 2016 weight generating network",
        ],
        "required_stripped_baseline": "Direct static parameter matrix without hypernetwork weight generation",
    },
    {
        "id": "conformal_geometric_algebra_cl41",
        "canonical_name": "Conformal Geometric Algebra Cl(4,1) Null-Cone Sphere Model",
        "citation": "Li, Hestenes & Rockwood (2001), Generalized Homogeneous Coordinates for Computational Geometry",
        "year": 2001,
        "domain": "geometric_algebra",
        "code_patterns": [
            r"\bcga_null_\w+",
            r"conformal_null_cone",
            r"torch\.cat\(\s*\[\s*\w+\s*,\s*0\.5\s*\*\s*\w+\s*,\s*ones\s*\]",
        ],
        "prose_aliases": [
            r"\bCl\(\s*4\s*,\s*1\s*\)",
            r"\bconformal\s+geometric\s+algebra\b",
            r"\bnull[- ]cone\s+(?:sphere|lift)\b",
            r"Hestenes\s+(?:1960s|2001)",
        ],
        "search_seeds": [
            "Conformal Geometric Algebra Cl(4,1) null cone sphere intersection Hestenes Li",
        ],
        "required_stripped_baseline": "Direct Euclidean squared-distance residual ||x - a||^2 - d^2 without 5D Cl(4,1) lift",
    },
    {
        "id": "kalman_rls_filter",
        "canonical_name": "Kalman Filter / Recursive Least Squares (RLS)",
        "citation": "Kalman (1960), A new approach to linear filtering; Plackett (1950) RLS",
        "year": 1960,
        "domain": "filtering_estimation",
        "code_patterns": [
            r"\bkalman_(?:gain|update|filter)\w*",
            r"\brls_(?:update|filter)\w*",
        ],
        "prose_aliases": [
            r"\bkalman\s+filter\b",
            r"\brecursive\s+least\s+squares\b",
        ],
        "search_seeds": [
            "Kalman filter recursive least squares state estimation",
        ],
        "required_stripped_baseline": "Exponential moving average (EMA) or unweighted least-squares update",
    },
    {
        "id": "langevin_mala_dynamics",
        "canonical_name": "Langevin / Metropolis-Adjusted Langevin Algorithm (MALA)",
        "citation": "Rossky, Doll & Friedman (1978); Roberts & Tweedie (1996) MALA",
        "year": 1978,
        "domain": "monte_carlo_sampling",
        "code_patterns": [
            r"\blangevin_step\b",
            r"\bmala_step\b",
        ],
        "prose_aliases": [
            r"\blangevin\s+dynamics\b",
            r"\bMALA\b",
            r"\bunadjusted\s+langevin\b",
        ],
        "search_seeds": [
            "Metropolis-adjusted Langevin algorithm MALA score-based sampling",
        ],
        "required_stripped_baseline": "Deterministic gradient descent without Brownian noise term",
    },
    {
        "id": "kabsch_alignment",
        "canonical_name": "Kabsch / Procrustes Rigid-Body Alignment",
        "citation": "Kabsch (1976), A solution for the best rotation to relate two sets of vectors, Acta Cryst. A",
        "year": 1976,
        "domain": "structural_geometry",
        "code_patterns": [
            r"\bkabsch_?(?:align|rmsd)?\b",
            r"\bprocrustes\b",
        ],
        "prose_aliases": [
            r"\bkabsch\s+(?:alignment|algorithm)\b",
            r"\borthogonal\s+procrustes\b",
        ],
        "search_seeds": [
            "Kabsch algorithm SVD optimal rotation rigid body alignment",
        ],
        "required_stripped_baseline": "Center-of-mass translation alignment without optimal rotation",
    },
    {
        "id": "gram_schmidt_qr",
        "canonical_name": "Gram-Schmidt Orthogonalization / QR Decomposition",
        "citation": "Gram (1883); Schmidt (1907); Francis (1961) QR",
        "year": 1907,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"torch\.linalg\.qr\(",
            r"np\.linalg\.qr\(",
            r"\bgram_schmidt\b",
        ],
        "prose_aliases": [
            r"\bgram[- ]schmidt\b",
            r"\bQR\s+decomposition\b",
        ],
        "search_seeds": [
            "Gram-Schmidt orthogonalization QR decomposition",
        ],
        "required_stripped_baseline": "Unorthogonalized dense linear projection",
    },
    {
        "id": "spectral_norm_power_iter",
        "canonical_name": "Spectral Normalization / Power Iteration",
        "citation": "von Mises & Pollaczek-Geiringer (1929); Miyato et al. (2018) Spectral Normalization",
        "year": 1929,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"\bspectral_norm\b",
            r"\bpower_iteration\b",
        ],
        "prose_aliases": [
            r"\bspectral\s+norm(?:alization)?\b",
            r"\bpower\s+iteration\b",
        ],
        "search_seeds": [
            "power iteration spectral normalization Miyato 2018",
        ],
        "required_stripped_baseline": "Frobenius norm scaling or unnormalized weights",
    },
    {
        "id": "rotary_rope_embeddings",
        "canonical_name": "Rotary Position Embeddings (RoPE)",
        "citation": "Su et al. (2021), RoFormer: Enhanced Transformer with Rotary Position Embedding",
        "year": 2021,
        "domain": "sequence_modeling",
        "code_patterns": [
            r"\bapply_rotary\w*",
            r"\brope_?(?:cos|sin|freqs|embed)\b",
        ],
        "prose_aliases": [
            r"\brotary\s+position(?:al)?\s+embedding\b",
            r"\bRoPE\b",
        ],
        "search_seeds": [
            "RoFormer rotary position embedding Su 2021",
        ],
        "required_stripped_baseline": "Additive absolute or sinusoidal positional encoding",
    },
    {
        "id": "low_rank_svd",
        "canonical_name": "Low-Rank Singular Value Decomposition (Eckart-Young-Mirsky)",
        "citation": "Eckart & Young (1936), Psychometrika; Golub & Van Loan",
        "year": 1936,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"torch\.linalg\.svd\(",
            r"torch\.svd_lowrank\(",
            r"np\.linalg\.svd\(",
        ],
        "prose_aliases": [
            r"\blow[- ]rank\s+SVD\b",
            r"\btruncated\s+SVD\b",
            r"\bEckart[- ]Young\b",
        ],
        "search_seeds": [
            "Eckart-Young truncated low-rank SVD",
        ],
        "required_stripped_baseline": "Full-rank dense matrix or random low-rank sketch",
    },
    {
        "id": "adam_rmsprop_momentum",
        "canonical_name": "Adam / RMSProp / Polyak Heavy-Ball Momentum",
        "citation": "Polyak (1964); Tieleman & Hinton (2012) RMSProp; Kingma & Ba (2014) Adam",
        "year": 2014,
        "domain": "first_order_optimization",
        "code_patterns": [
            r"optim\.(?:AdamW?|RMSprop|SGD)\(",
            r"\bexp_avg_sq\b",
        ],
        "prose_aliases": [
            r"\bAdamW?\b",
            r"\bRMSProp\b",
            r"\bPolyak\s+momentum\b",
        ],
        "search_seeds": [
            "Adam adaptive moment estimation Kingma Ba 2014",
        ],
        "required_stripped_baseline": "Vanilla SGD without adaptive second-moment scaling",
    },
    {
        "id": "simulated_annealing",
        "canonical_name": "Simulated Annealing",
        "citation": "Kirkpatrick, Gelatt & Vecchi (1983), Science",
        "year": 1983,
        "domain": "combinatorial_optimization",
        "code_patterns": [
            r"\bsimulated_annealing\b",
            r"\banneal_temp\b",
        ],
        "prose_aliases": [
            r"\bsimulated\s+annealing\b",
            r"Kirkpatrick\s+(?:et\s+al\.?\s+)?1983",
        ],
        "search_seeds": [
            "Simulated annealing Kirkpatrick Gelatt Vecchi 1983",
        ],
        "required_stripped_baseline": "Constant-temperature local search or greedy descent",
    },
    {
        "id": "metropolis_hastings",
        "canonical_name": "Metropolis-Hastings Markov Chain Monte Carlo",
        "citation": "Metropolis et al. (1953), J. Chem. Phys.; Hastings (1970), Biometrika",
        "year": 1953,
        "domain": "monte_carlo_sampling",
        "code_patterns": [
            r"\bmetropolis_hastings\b",
            r"\bmh_accept\b",
        ],
        "prose_aliases": [
            r"\bmetropolis[- ]hastings\b",
            r"\bMetropolis\s+criterion\b",
        ],
        "search_seeds": [
            "Metropolis-Hastings MCMC acceptance ratio 1953 1970",
        ],
        "required_stripped_baseline": "Uniform random proposal or greedy hill climbing",
    },
    {
        "id": "dft_chebyshev_basis",
        "canonical_name": "Discrete Fourier / Chebyshev Polynomial Basis",
        "citation": "Cooley & Tukey (1965) FFT; Chebyshev (1854)",
        "year": 1854,
        "domain": "spectral_methods",
        "code_patterns": [
            r"torch\.fft\.",
            r"\bchebyshev_?(?:basis|poly)\b",
        ],
        "prose_aliases": [
            r"\bdiscrete\s+fourier\b",
            r"\bchebyshev\s+(?:basis|polynomial)\b",
            r"\bFFT\b",
        ],
        "search_seeds": [
            "Chebyshev polynomial spectral basis discrete Fourier transform",
        ],
        "required_stripped_baseline": "Standard monomial or pointwise spatial representation",
    },
    {
        "id": "dijkstra_bellman_ford",
        "canonical_name": "Dijkstra / Bellman-Ford Shortest-Path Relaxation",
        "citation": "Dijkstra (1959), Numer. Math.; Bellman (1958); Ford (1956)",
        "year": 1958,
        "domain": "graph_algorithms",
        "code_patterns": [
            r"\bdijkstra\b",
            r"\bbellman_ford\b",
        ],
        "prose_aliases": [
            r"\bdijkstra\b",
            r"\bbellman[- ]ford\b",
        ],
        "search_seeds": [
            "Dijkstra Bellman-Ford shortest path dynamic programming",
        ],
        "required_stripped_baseline": "BFS hop-count or unrelaxed edge distances",
    },
    {
        "id": "conjugate_gradient",
        "canonical_name": "Conjugate Gradient Method",
        "citation": "Hestenes & Stiefel (1952), Methods of conjugate gradients for solving linear systems",
        "year": 1952,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"\bconjugate_gradient\b",
            r"\bcg_solve\b",
        ],
        "prose_aliases": [
            r"\bconjugate\s+gradient\b",
            r"Hestenes\s*(?:&|and)\s*Stiefel",
        ],
        "search_seeds": [
            "Conjugate gradient Hestenes Stiefel 1952",
        ],
        "required_stripped_baseline": "Steepest gradient descent without conjugate directions",
    },
    {
        "id": "bfgs_lbfgs",
        "canonical_name": "BFGS / L-BFGS Quasi-Newton Optimization",
        "citation": "Broyden, Fletcher, Goldfarb & Shanno (1970); Liu & Nocedal (1989) L-BFGS",
        "year": 1970,
        "domain": "numerical_optimization",
        "code_patterns": [
            r"\blbfgs\b",
            r"optim\.LBFGS\(",
            r"scipy\.optimize\.minimize.*BFGS",
        ],
        "prose_aliases": [
            r"\bL-?BFGS\b",
            r"\bquasi[- ]Newton\b",
        ],
        "search_seeds": [
            "L-BFGS limited memory quasi-Newton Liu Nocedal 1989",
        ],
        "required_stripped_baseline": "First-order gradient descent without secant Hessian approximation",
    },
    {
        "id": "cholesky_lu_solve",
        "canonical_name": "Cholesky / LU Direct Linear Solve",
        "citation": "Cholesky (1924); Turing (1948) LU decomposition",
        "year": 1924,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"torch\.linalg\.cholesky\(",
            r"torch\.cholesky_solve\(",
            r"torch\.linalg\.lu\(",
            r"torch\.linalg\.solve\(",
        ],
        "prose_aliases": [
            r"\bCholesky\s+(?:decomposition|factorization|solve)\b",
            r"\bLU\s+(?:decomposition|factorization|solve)\b",
        ],
        "search_seeds": [
            "Cholesky LU decomposition direct linear system solve",
        ],
        "required_stripped_baseline": "Standard direct linear solver without novel geometry claims",
    },
    {
        "id": "softmax_temperature_scaling",
        "canonical_name": "Softmax Temperature Scaling (Gibbs / Boltzmann Distribution)",
        "citation": "Boltzmann (1877); Bridle (1990); Guo et al. (2017) Calibration",
        "year": 1990,
        "domain": "probability_calibration",
        "code_patterns": [
            r"(?:F|torch)\.softmax\([^)]*/\s*(?:temp|tau|temperature)",
            r"torch\.softmax\(\s*logits\s*,\s*dim\s*=\s*-1\s*\)",
        ],
        "prose_aliases": [
            r"\btemperature\s+scaling\b",
            r"\bBoltzmann\s+entropy\b",
            r"\bGibbs\s+distribution\b",
        ],
        "search_seeds": [
            "temperature scaling softmax calibration Boltzmann Gibbs distribution",
        ],
        "required_stripped_baseline": "Unscaled argmax or T=1.0 softmax",
    },
]


@lru_cache(maxsize=1)
def _compiled_registry() -> List[Tuple[Dict[str, Any], List[Pattern[str]], List[Pattern[str]]]]:
    compiled = []
    for entry in TEXTBOOK_PRIMITIVES:
        c_pats = [re.compile(p) for p in entry.get("code_patterns", ())]
        p_pats = [re.compile(p, re.IGNORECASE) for p in entry.get("prose_aliases", ())]
        compiled.append((entry, c_pats, p_pats))
    return compiled


def _snippet(haystack: str, m: re.Match[str], radius: int = 45) -> str:
    s = max(0, m.start() - radius)
    e = min(len(haystack), m.end() + radius)
    return haystack[s:e].replace("\n", " ").strip()


def match_textbook_primitives(text: str, code: str = "") -> List[Dict[str, Any]]:
    """Match textbook primitives in `text` (prose/docstrings) and `code` (Python/kernel code).

    Returns a deduplicated list of matched registry entries enriched with
    `matched_via` (`["code", "prose"]`), `reasons`, and `snippets`.
    """
    prose_haystack = text or ""
    code_haystack = code if code else prose_haystack
    combined_prose = (
        prose_haystack
        if (not code or code == prose_haystack)
        else f"{prose_haystack}\n{code}"
    )

    matches: List[Dict[str, Any]] = []
    for entry, c_pats, p_pats in _compiled_registry():
        reasons: List[Dict[str, str]] = []
        via: List[str] = []

        for pat in c_pats:
            m = pat.search(code_haystack)
            if m:
                if "code" not in via:
                    via.append("code")
                reasons.append({
                    "source": "code",
                    "pattern": pat.pattern,
                    "match": m.group(0),
                    "snippet": _snippet(code_haystack, m),
                })

        for pat in p_pats:
            m = pat.search(combined_prose)
            if m:
                if "prose" not in via:
                    via.append("prose")
                reasons.append({
                    "source": "prose",
                    "pattern": pat.pattern,
                    "match": m.group(0),
                    "snippet": _snippet(combined_prose, m),
                })

        if reasons:
            matches.append({
                "id": entry["id"],
                "canonical_name": entry["canonical_name"],
                "citation": entry["citation"],
                "year": entry["year"],
                "domain": entry["domain"],
                "search_seeds": list(entry["search_seeds"]),
                "required_stripped_baseline": entry["required_stripped_baseline"],
                "matched_via": via,
                "n_matches": len(reasons),
                "reasons": reasons[:6],
            })
    return matches
