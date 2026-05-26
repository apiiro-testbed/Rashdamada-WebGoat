var dataFetched = false;

function selectUser(){

		var newEmployeeID = document.getElementById("UserSelect").options[document.getElementById("UserSelect").selectedIndex].value;

	    if (navigator.userAgent.indexOf("MSIE ") == -1)
    {
			document.getElementById("employeeRecord").innerHTML = document.getElementById(newEmployeeID).innerHTML;
    }
    else
    {
    		//IE is a buggy ....

		var TR = document.createElement("tr");
    	var TD0 = document.createElement("td");
    	var TD1 = document.createElement("td");
    	var TD2 = document.createElement("td");
    	var TD3 = document.createElement("td");
    	var TD4 = document.createElement("td");
    	
    	var text0 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[0].firstChild.nodeValue);
    	var text1 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[1].firstChild.nodeValue);
    	var text2 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[2].firstChild.nodeValue);
    	var text3 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[3].firstChild.nodeValue);
    	var text4 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[4].firstChild.nodeValue);

    	TD0.appendChild(text0);
    	TD1.appendChild(text1);
    	TD2.appendChild(text2);
    	TD3.appendChild(text3);
    	TD4.appendChild(text4);
    	
    	TR.appendChild(TD0);
    	TR.appendChild(TD1);
    	TR.appendChild(TD2);
    	TR.appendChild(TD3);
    	TR.appendChild(TD4);
    	
    	document.getElementById("employeeRecord").appendChild(TR);    	
    }   
    
}


function fetchUserData(){
	if(!dataFetched){
		dataFetched = true;		
		ajaxFunction(document.getElementById("userID").value);
	}
}





function ajaxFunction(userId)
  {
         
	var xmlHttp;
  try
    {

    // Firefox, Opera 8.0+, Safari
    xmlHttp=new XMLHttpRequest();

    }
  catch (e)
    {
 
    // Internet Explorer
    try
      {
      xmlHttp=new ActiveXObject("Msxml2.XMLHTTP");
      }
    catch (e)
      {
      try
        {
       
        xmlHttp=new ActiveXObject("Microsoft.XMLHTTP");
        }
      catch (e)
        {
        alert("Your browser does not support AJAX!");
        return false;
        }
      }
    }
    xmlHttp.onreadystatechange=function()
      {
      var result = xmlHttp.responseText;

      if(xmlHttp.readyState==4)
        {
        	//We need to do this because IE is buggy
        	var newdiv = document.createElement("div");
        	// Sanitize the server response before inserting it into the DOM.
        	// The response is expected to contain a table of employee records;
        	// any other tags or attributes (scripts, event handlers, javascript:
        	// URIs) are stripped to prevent XSS (CWE-79).
        	appendSanitizedHtml(newdiv, result);
        	var container = document.getElementById("hiddenEmployeeRecords");
        	container.appendChild(newdiv);
        }
      }
    xmlHttp.open("GET","lessons/Ajax/clientSideFiltering.jsp?userId=" + encodeURIComponent(userId),true);
    xmlHttp.send(null);
  }

// Parses an HTML string and appends a sanitized copy of its body contents
// to the given parent element. Only a small allow-list of structural tags
// and safe attributes are preserved; everything else (scripts, event
// handlers, javascript:/data: URIs) is dropped. This is used in place of
// the unsafe `element.innerHTML = untrustedHtml` pattern.
function appendSanitizedHtml(parent, html) {
    var allowedTags = {
        TABLE: true, THEAD: true, TBODY: true, TFOOT: true,
        TR: true, TD: true, TH: true, CAPTION: true, COL: true, COLGROUP: true,
        DIV: true, SPAN: true, P: true, BR: true, HR: true,
        B: true, I: true, U: true, EM: true, STRONG: true, SMALL: true,
        UL: true, OL: true, LI: true,
        H1: true, H2: true, H3: true, H4: true, H5: true, H6: true
    };
    var allowedAttrs = {
        id: true, "class": true, style: false /* drop style to avoid CSS-based attacks */,
        align: true, valign: true, width: true, height: true,
        border: true, cellspacing: true, cellpadding: true,
        colspan: true, rowspan: true, scope: true
    };
    var jsUriRe = /^\s*(javascript|data|vbscript):/i;

    function sanitizeElement(el) {
        if (!allowedTags[el.tagName]) {
            if (el.parentNode) {
                el.parentNode.removeChild(el);
            }
            return;
        }
        var attrs = el.attributes;
        for (var i = attrs.length - 1; i >= 0; i--) {
            var name = attrs[i].name;
            var value = attrs[i].value;
            var lname = name.toLowerCase();
            if (lname.indexOf("on") === 0) {
                el.removeAttribute(name);
                continue;
            }
            if (!allowedAttrs[lname]) {
                el.removeAttribute(name);
                continue;
            }
            if (jsUriRe.test(value)) {
                el.removeAttribute(name);
            }
        }
        var children = Array.prototype.slice.call(el.children);
        for (var j = 0; j < children.length; j++) {
            sanitizeElement(children[j]);
        }
    }

    var doc;
    try {
        doc = new DOMParser().parseFromString(String(html), "text/html");
    } catch (e) {
        // If DOMParser is not available or parsing fails, fall back to
        // inserting only the textual content so no markup is executed.
        parent.appendChild(document.createTextNode(String(html)));
        return;
    }

    var bodyChildren = Array.prototype.slice.call(doc.body.children);
    for (var k = 0; k < bodyChildren.length; k++) {
        sanitizeElement(bodyChildren[k]);
    }
    // After sanitization the remaining children in doc.body are safe to import.
    var safeChildren = Array.prototype.slice.call(doc.body.childNodes);
    for (var m = 0; m < safeChildren.length; m++) {
        parent.appendChild(document.importNode(safeChildren[m], true));
    }
}